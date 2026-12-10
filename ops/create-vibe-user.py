#!/usr/bin/env python3
"""Provision a VibeStation user in LibreChat and/or issue a personal LiteLLM virtual key."""

from __future__ import annotations

import argparse
import getpass
import json
import math
import os
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_FALLBACK_MODEL = "gemini-4-neon"
DEFAULT_COMPOSE_PROJECT = "vibestation"
DEFAULT_LIBRECHAT_SERVICE = "librechat"
DEFAULT_LITELLM_URL = "http://127.0.0.1:4000"
DEFAULT_CHAT_URL = "https://vibe-chat.thedivazo.dev"
DEFAULT_API_URL = "https://vibe-station.thedivazo.dev/v1"
DEFAULT_TIMEOUT_SECONDS = 20

PASSWORD_LOWER = "abcdefghijkmnopqrstuvwxyz"
PASSWORD_UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ"
PASSWORD_DIGITS = "23456789"
PASSWORD_ALPHABET = PASSWORD_LOWER + PASSWORD_UPPER + PASSWORD_DIGITS

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


class ScriptError(Exception):
    """Expected operational or validation error with a user-friendly message."""


@dataclass
class ProvisionConfig:
    email: str | None
    name: str | None
    username: str | None
    password: str | None
    password_generated: bool
    email_verified: bool
    create_librechat: bool
    create_key: bool
    key_alias: str | None
    user_id: str | None
    models: list[str]
    all_models: bool
    max_budget: float | None
    budget_duration: str | None
    duration: str | None
    rpm_limit: int | None
    tpm_limit: int | None
    project_dir: Path
    env_file: Path | None
    compose_file: Path
    compose_project: str
    librechat_service: str
    litellm_url: str
    master_key: str | None
    chat_url: str
    api_url: str
    timeout: int
    skip_verify: bool
    dry_run: bool
    json_output: bool


def strip_ansi(text: str) -> str:
    return ANSI_ESCAPE_RE.sub("", text)


def load_env_file(path: Path) -> dict[str, str]:
    """Parse a .env file using stdlib only without stripping '#' inside passwords."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values

    for raw_line in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export ") and len(line) > 7:
            line = line[7:].strip()
        if "=" not in line:
            continue

        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not key:
            continue

        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            quote = value[0]
            value = value[1:-1]
            if quote == '"':
                value = value.replace(r'\"', '"').replace(r"\\", "\\")

        values[key] = value

    return values


def _unquote_yaml_scalar(raw: str) -> str:
    value = raw.strip()
    if not value:
        return ""
    if value[0] in ("'", '"'):
        quote = value[0]
        end = value.find(quote, 1)
        if end != -1:
            return value[1:end].strip()
    if " #" in value:
        value = value.split(" #", 1)[0].strip()
    return value


def load_litellm_models(path: Path) -> list[str]:
    """Extract model_name entries under model_list in litellm.yaml."""
    if not path.is_file():
        return [DEFAULT_FALLBACK_MODEL]

    models: list[str] = []
    in_model_list = False
    for raw_line in path.read_text(encoding="utf-8-sig").splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        if not raw_line[0].isspace():
            in_model_list = bool(re.match(r"^model_list\s*:", raw_line))
            continue

        if not in_model_list:
            continue

        match = re.match(r"^\s*(?:-\s*)?model_name\s*:\s*(.+)$", raw_line)
        if match:
            model_name = _unquote_yaml_scalar(match.group(1))
            if model_name and model_name not in models:
                models.append(model_name)

    return models or [DEFAULT_FALLBACK_MODEL]


def generate_password(length: int = 20) -> str:
    if length < 12:
        raise ValueError("Generated password length must be at least 12")
    chars = [
        secrets.choice(PASSWORD_LOWER),
        secrets.choice(PASSWORD_UPPER),
        secrets.choice(PASSWORD_DIGITS),
    ]
    chars.extend(secrets.choice(PASSWORD_ALPHABET) for _ in range(length - len(chars)))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def validate_email(raw_email: str) -> str:
    email = raw_email.strip().lower()
    if not email or CONTROL_CHAR_RE.search(email) or any(ch.isspace() for ch in email):
        raise ScriptError(f"Invalid email address: {raw_email!r}")
    if email.startswith("-"):
        raise ScriptError(f"Invalid email address (cannot start with '-'): {raw_email!r}")
    if email.count("@") != 1:
        raise ScriptError(f"Invalid email address: {raw_email!r}")
    local, domain = email.split("@", 1)
    if not local or not domain or "." not in domain or domain.startswith(".") or domain.endswith("."):
        raise ScriptError(f"Invalid email address: {raw_email!r}")
    return email


def derive_username(email: str) -> str:
    local = email.split("@", 1)[0].lower()
    sanitized = re.sub(r"[^a-z0-9._-]+", "-", local).strip("-._")
    if not sanitized:
        return "user"
    return sanitized


def validate_identifier(value: str, field_name: str, *, allow_spaces: bool = False) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ScriptError(f"{field_name} cannot be empty.")
    if CONTROL_CHAR_RE.search(cleaned):
        raise ScriptError(f"{field_name} cannot contain control characters or newlines.")
    if not allow_spaces and any(ch.isspace() for ch in cleaned):
        raise ScriptError(f"{field_name} cannot contain whitespace: {cleaned!r}")
    if cleaned.startswith("-"):
        raise ScriptError(f"{field_name} cannot start with '-': {cleaned!r}")
    return cleaned


def validate_password(password: str) -> str:
    if len(password) < 8:
        raise ScriptError("Password must be at least 8 characters long.")
    if "\n" in password or "\r" in password or "\x00" in password:
        raise ScriptError("Password cannot contain newlines or NUL bytes.")
    return password


def prompt_password_interactive() -> str:
    first = getpass.getpass("LibreChat password: ")
    second = getpass.getpass("Confirm password: ")
    if first != second:
        raise ScriptError("Passwords do not match.")
    return validate_password(first)


def _extract_error_message(body_text: str) -> str:
    text = body_text.strip()
    if not text:
        return "empty response body"
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return text[:400]

    if isinstance(parsed, dict):
        detail = parsed.get("detail")
        if isinstance(detail, str) and detail.strip():
            return detail.strip()
        if isinstance(detail, dict):
            msg = detail.get("error") or detail.get("message")
            if isinstance(msg, str) and msg.strip():
                return msg.strip()
        error_obj = parsed.get("error")
        if isinstance(error_obj, dict):
            msg = error_obj.get("message")
            if isinstance(msg, str) and msg.strip():
                return msg.strip()
        if isinstance(error_obj, str) and error_obj.strip():
            return error_obj.strip()
        message = parsed.get("message")
        if isinstance(message, str) and message.strip():
            return message.strip()
    return text[:400]


def litellm_request(
    base_url: str,
    path: str,
    *,
    method: str = "GET",
    token: str | None = None,
    payload: dict[str, Any] | None = None,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
) -> Any:
    url = f"{base_url.rstrip('/')}/{path.lstrip('/')}"
    headers = {"Accept": "application/json"}
    data: bytes | None = None

    if token:
        headers["Authorization"] = f"Bearer {token}"
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")

    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        detail = _extract_error_message(err_body)
        raise ScriptError(f"LiteLLM {method} {path} failed (HTTP {exc.code}): {detail}") from exc
    except urllib.error.URLError as exc:
        raise ScriptError(f"Cannot reach LiteLLM at {url}: {exc.reason}") from exc
    except TimeoutError as exc:
        raise ScriptError(f"LiteLLM {method} {path} timed out after {timeout}s.") from exc

    if not raw.strip():
        return {}
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ScriptError(f"LiteLLM {method} {path} returned invalid JSON: {raw[:200]}") from exc


def check_litellm_readiness(base_url: str, timeout: int) -> None:
    data = litellm_request(base_url, "/health/readiness", timeout=timeout)
    if not isinstance(data, dict) or data.get("status") != "healthy" or data.get("db") != "connected":
        raise ScriptError(f"LiteLLM is not ready: {data!r}")


def fetch_litellm_models(base_url: str, token: str, timeout: int) -> list[str]:
    data = litellm_request(base_url, "/v1/models", token=token, timeout=timeout)
    entries = data.get("data") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        raise ScriptError(f"Unexpected /v1/models response from LiteLLM: {data!r}")
    model_ids: list[str] = []
    for item in entries:
        if isinstance(item, dict) and isinstance(item.get("id"), str):
            model_ids.append(item["id"])
    return model_ids


def build_key_payload(config: ProvisionConfig) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "key_alias": config.key_alias,
        "key_type": "llm_api",
    }
    if config.user_id:
        payload["user_id"] = config.user_id
    if not config.all_models and config.models:
        payload["models"] = config.models
    if config.max_budget is not None:
        payload["max_budget"] = config.max_budget
    if config.budget_duration is not None:
        payload["budget_duration"] = config.budget_duration
    if config.duration is not None:
        payload["duration"] = config.duration
    if config.rpm_limit is not None:
        payload["rpm_limit"] = config.rpm_limit
    if config.tpm_limit is not None:
        payload["tpm_limit"] = config.tpm_limit

    metadata: dict[str, str] = {"managed_by": "ops/create-vibe-user.py"}
    if config.email:
        metadata["email"] = config.email
    if config.username:
        metadata["username"] = config.username
    if config.name:
        metadata["name"] = config.name
    payload["metadata"] = metadata
    return payload


def generate_litellm_key(config: ProvisionConfig) -> dict[str, Any]:
    assert config.master_key is not None
    payload = build_key_payload(config)
    response = litellm_request(
        config.litellm_url,
        "/key/generate",
        method="POST",
        token=config.master_key,
        payload=payload,
        timeout=config.timeout,
    )
    if not isinstance(response, dict):
        raise ScriptError(f"Unexpected /key/generate response: {response!r}")

    api_key = response.get("key")
    if not isinstance(api_key, str) or not api_key.startswith("sk-"):
        raise ScriptError("LiteLLM /key/generate did not return a valid 'sk-...' key.")
    return response


def delete_litellm_key(base_url: str, master_key: str, api_key: str, timeout: int) -> None:
    litellm_request(
        base_url,
        "/key/delete",
        method="POST",
        token=master_key,
        payload={"keys": [api_key]},
        timeout=timeout,
    )


def build_librechat_command(config: ProvisionConfig) -> list[str]:
    assert config.email is not None
    assert config.name is not None
    assert config.username is not None

    cmd = ["docker", "compose", "-p", config.compose_project]
    if config.env_file is not None and config.env_file.is_file():
        cmd.extend(["--env-file", str(config.env_file)])
    cmd.extend(
        [
            "-f",
            str(config.compose_file),
            "exec",
            "-T",
            config.librechat_service,
            "node",
            "config/create-user.js",
            config.email,
            config.name,
            config.username,
            f"--email-verified={'true' if config.email_verified else 'false'}",
        ]
    )
    return cmd


def create_librechat_user(config: ProvisionConfig) -> None:
    assert config.password is not None
    cmd = build_librechat_command(config)
    try:
        proc = subprocess.run(
            cmd,
            input=f"{config.password}\n",
            text=True,
            capture_output=True,
            timeout=60,
            check=False,
        )
    except FileNotFoundError as exc:
        raise ScriptError("Docker CLI ('docker') was not found in PATH.") from exc
    except subprocess.TimeoutExpired as exc:
        raise ScriptError("Timed out while running LibreChat create-user command.") from exc

    if proc.returncode != 0:
        combined = strip_ansi("\n".join(part for part in (proc.stdout, proc.stderr) if part).strip())
        # Keep error lines concise and avoid echoing password prompts if anything leaked.
        lines = [line.strip() for line in combined.splitlines() if line.strip()]
        details = "\n".join(lines[-10:]) if lines else f"exit code {proc.returncode}"
        raise ScriptError(f"Failed to create LibreChat user:\n{details}")


def verify_key_models(config: ProvisionConfig, api_key: str) -> list[str]:
    available = fetch_litellm_models(config.litellm_url, api_key, config.timeout)
    if not config.all_models and config.models:
        missing = [m for m in config.models if m not in available]
        if missing:
            raise ScriptError(
                "Generated LiteLLM key does not expose expected model(s): "
                f"{', '.join(missing)} (got: {', '.join(available) or 'none'})"
            )
    return available


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="create-vibe-user.py",
        description=(
            "Create a LibreChat user account and/or generate a personal LiteLLM virtual API key "
            "for VibeStation."
        ),
    )
    parser.add_argument(
        "email",
        nargs="?",
        help="User email for LibreChat login (optional only with --key-only when --key-alias or --username is set).",
    )

    identity = parser.add_argument_group("user identity")
    identity.add_argument("--name", help="Display name in LibreChat (default: derived from username).")
    identity.add_argument("--username", help="Username in LibreChat (default: derived from email local part).")
    password_group = identity.add_mutually_exclusive_group()
    password_group.add_argument(
        "--password",
        help="Explicit LibreChat password (prefer --prompt-password or auto-generation).",
    )
    password_group.add_argument(
        "--prompt-password",
        action="store_true",
        help="Prompt interactively for the LibreChat password.",
    )
    identity.add_argument(
        "--unverified",
        action="store_true",
        help="Create LibreChat user with emailVerified=false (default: true).",
    )

    mode = parser.add_argument_group("mode")
    mode_group = mode.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--key-only",
        action="store_true",
        help="Only create a LiteLLM virtual API key (skip LibreChat user creation).",
    )
    mode_group.add_argument(
        "--librechat-only",
        action="store_true",
        help="Only create a LibreChat user (skip LiteLLM virtual API key creation).",
    )

    litellm = parser.add_argument_group("LiteLLM key options")
    litellm.add_argument("--key-alias", help="LiteLLM key alias (default: username).")
    litellm.add_argument("--user-id", help="LiteLLM user_id for spend tracking (default: username).")
    model_group = litellm.add_mutually_exclusive_group()
    model_group.add_argument(
        "--model",
        action="append",
        dest="models",
        help="Allowed model name in LiteLLM (repeatable; default: models from litellm.yaml).",
    )
    model_group.add_argument(
        "--all-models",
        action="store_true",
        help="Allow access to all models configured in LiteLLM.",
    )
    litellm.add_argument("--max-budget", type=float, help="Maximum budget in USD (e.g. 5 or 10.5).")
    litellm.add_argument(
        "--budget-duration",
        help="Budget reset window in LiteLLM format (e.g. 1d, 7d, 30d, 1mo).",
    )
    litellm.add_argument(
        "--duration",
        help="Key lifetime in LiteLLM format (e.g. 24h, 30d, 365d). Omit for non-expiring key.",
    )
    litellm.add_argument("--rpm-limit", type=int, help="Requests-per-minute limit for the key.")
    litellm.add_argument("--tpm-limit", type=int, help="Tokens-per-minute limit for the key.")

    infra = parser.add_argument_group("infrastructure")
    infra.add_argument(
        "--project-dir",
        type=Path,
        help="VibeStation directory containing compose.yaml, litellm.yaml, and .env (default: repo root).",
    )
    infra.add_argument("--env-file", type=Path, help="Path to .env file (default: <project-dir>/.env if present).")
    infra.add_argument(
        "--compose-file",
        type=Path,
        help="Path to compose.yaml (default: <project-dir>/compose.yaml).",
    )
    infra.add_argument(
        "--compose-project",
        default=DEFAULT_COMPOSE_PROJECT,
        help=f"Docker Compose project name (default: {DEFAULT_COMPOSE_PROJECT}).",
    )
    infra.add_argument(
        "--librechat-service",
        default=DEFAULT_LIBRECHAT_SERVICE,
        help=f"Docker Compose service name for LibreChat (default: {DEFAULT_LIBRECHAT_SERVICE}).",
    )
    infra.add_argument(
        "--litellm-url",
        help=f"LiteLLM base URL (default: LITELLM_URL env or {DEFAULT_LITELLM_URL}).",
    )
    infra.add_argument(
        "--master-key",
        help="LiteLLM master key (default: LITELLM_MASTER_KEY from environment or .env).",
    )
    infra.add_argument(
        "--chat-url",
        help=f"Public LibreChat URL shown in output (default: CHAT_URL or {DEFAULT_CHAT_URL}).",
    )
    infra.add_argument(
        "--api-url",
        help=f"Public OpenAI-compatible API URL shown in output (default: API_URL or {DEFAULT_API_URL}).",
    )
    infra.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"HTTP timeout in seconds (default: {DEFAULT_TIMEOUT_SECONDS}).",
    )

    behavior = parser.add_argument_group("behavior")
    behavior.add_argument(
        "--skip-verify",
        action="store_true",
        help="Skip verifying the newly created LiteLLM key against /v1/models.",
    )
    behavior.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate configuration and show planned actions without making any changes.",
    )
    behavior.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Print structured JSON result to stdout.",
    )
    return parser


def resolve_config(args: argparse.Namespace) -> ProvisionConfig:
    create_librechat = not args.key_only
    create_key = not args.librechat_only

    default_project_dir = Path(__file__).resolve().parent.parent
    project_dir = (args.project_dir or default_project_dir).resolve()

    if args.env_file is not None:
        env_file: Path | None = args.env_file.resolve()
        if not env_file.is_file():
            raise ScriptError(f"Env file not found: {env_file}")
    else:
        candidate_env = project_dir / ".env"
        env_file = candidate_env if candidate_env.is_file() else None

    file_env = load_env_file(env_file) if env_file is not None else {}

    def get_setting(cli_value: str | None, env_name: str, default: str | None = None) -> str | None:
        if cli_value is not None and cli_value != "":
            return cli_value
        env_val = os.environ.get(env_name)
        if env_val:
            return env_val
        file_val = file_env.get(env_name)
        if file_val:
            return file_val
        return default

    email: str | None = None
    if args.email is not None:
        email = validate_email(args.email)
    elif create_librechat:
        raise ScriptError("Email is required unless --key-only is used.")

    username: str | None = None
    if args.username is not None:
        username = validate_identifier(args.username, "username").lower()
    elif email is not None:
        username = derive_username(email)

    name: str | None = None
    if args.name is not None:
        name = validate_identifier(args.name, "name", allow_spaces=True)
    elif username is not None:
        name = username

    key_alias: str | None = None
    if create_key:
        raw_alias = args.key_alias or username
        if not raw_alias:
            raise ScriptError("With --key-only without email, specify --key-alias or --username.")
        key_alias = validate_identifier(raw_alias, "key_alias")

    user_id: str | None = None
    if create_key:
        raw_user_id = args.user_id or username or key_alias
        if raw_user_id:
            user_id = validate_identifier(raw_user_id, "user_id")

    if args.max_budget is not None:
        if not math.isfinite(args.max_budget) or args.max_budget <= 0:
            raise ScriptError("--max-budget must be a positive number.")
    if args.rpm_limit is not None and args.rpm_limit <= 0:
        raise ScriptError("--rpm-limit must be a positive integer.")
    if args.tpm_limit is not None and args.tpm_limit <= 0:
        raise ScriptError("--tpm-limit must be a positive integer.")
    if args.timeout <= 0:
        raise ScriptError("--timeout must be a positive integer.")

    budget_duration = (
        validate_identifier(args.budget_duration, "budget_duration")
        if args.budget_duration is not None
        else None
    )
    duration = (
        validate_identifier(args.duration, "duration")
        if args.duration is not None
        else None
    )
    if budget_duration is not None and args.max_budget is None:
        raise ScriptError("--budget-duration requires --max-budget.")

    if args.all_models:
        models: list[str] = []
    elif args.models:
        models = []
        for item in args.models:
            cleaned = validate_identifier(item, "model")
            if cleaned not in models:
                models.append(cleaned)
    else:
        models = load_litellm_models(project_dir / "litellm.yaml")

    password: str | None = None
    password_generated = False
    if create_librechat:
        if args.password is not None:
            password = validate_password(args.password)
        elif args.prompt_password:
            password = "<prompted>" if args.dry_run else prompt_password_interactive()
        else:
            password = "<auto-generated>" if args.dry_run else generate_password()
            password_generated = True

    master_key = get_setting(args.master_key, "LITELLM_MASTER_KEY")
    if create_key and not master_key:
        raise ScriptError(
            "LITELLM_MASTER_KEY is required to create a LiteLLM key. "
            "Pass --master-key, export LITELLM_MASTER_KEY, or provide --env-file."
        )

    litellm_url = (get_setting(args.litellm_url, "LITELLM_URL", DEFAULT_LITELLM_URL) or DEFAULT_LITELLM_URL).rstrip("/")
    chat_url = (get_setting(args.chat_url, "CHAT_URL", DEFAULT_CHAT_URL) or DEFAULT_CHAT_URL).rstrip("/")
    api_url = (get_setting(args.api_url, "API_URL", DEFAULT_API_URL) or DEFAULT_API_URL).rstrip("/")
    compose_file = (args.compose_file or (project_dir / "compose.yaml")).resolve()

    return ProvisionConfig(
        email=email,
        name=name,
        username=username,
        password=password,
        password_generated=password_generated,
        email_verified=not args.unverified,
        create_librechat=create_librechat,
        create_key=create_key,
        key_alias=key_alias,
        user_id=user_id,
        models=models,
        all_models=args.all_models,
        max_budget=args.max_budget,
        budget_duration=budget_duration,
        duration=duration,
        rpm_limit=args.rpm_limit,
        tpm_limit=args.tpm_limit,
        project_dir=project_dir,
        env_file=env_file,
        compose_file=compose_file,
        compose_project=args.compose_project,
        librechat_service=args.librechat_service,
        litellm_url=litellm_url,
        master_key=master_key,
        chat_url=chat_url,
        api_url=api_url,
        timeout=args.timeout,
        skip_verify=args.skip_verify,
        dry_run=args.dry_run,
        json_output=args.json_output,
    )


def format_dry_run_plan(config: ProvisionConfig) -> dict[str, Any]:
    plan: dict[str, Any] = {
        "dry_run": True,
        "project_dir": str(config.project_dir),
        "env_file": str(config.env_file) if config.env_file else None,
    }
    if config.create_key:
        plan["litellm"] = {
            "url": f"{config.litellm_url}/key/generate",
            "payload": build_key_payload(config),
            "verify_models": not config.skip_verify,
        }
    if config.create_librechat:
        plan["librechat"] = {
            "command": build_librechat_command(config),
            "email": config.email,
            "name": config.name,
            "username": config.username,
            "email_verified": config.email_verified,
            "password_source": "generated" if config.password_generated else "provided",
        }
    return plan


def print_human_dry_run(plan: dict[str, Any]) -> None:
    print("Dry run (no changes will be made):")
    print(f"  Project dir : {plan['project_dir']}")
    print(f"  Env file    : {plan['env_file'] or '(none, using process env)'}")
    if "litellm" in plan:
        print("\n[1] LiteLLM virtual key:")
        print(f"  POST {plan['litellm']['url']}")
        print(f"  Payload: {json.dumps(plan['litellm']['payload'], ensure_ascii=False)}")
        print(f"  Verify /v1/models: {plan['litellm']['verify_models']}")
    if "librechat" in plan:
        step = "[2]" if "litellm" in plan else "[1]"
        lc = plan["librechat"]
        print(f"\n{step} LibreChat user:")
        print(f"  Email          : {lc['email']}")
        print(f"  Name           : {lc['name']}")
        print(f"  Username       : {lc['username']}")
        print(f"  Email verified : {lc['email_verified']}")
        print(f"  Password       : ({lc['password_source']}, passed via stdin)")
        print(f"  Command        : {shlex.join(lc['command'])}")


def print_human_result(result: dict[str, Any]) -> None:
    print("VibeStation user provisioned successfully.\n")

    librechat = result.get("librechat")
    if isinstance(librechat, dict):
        print("LibreChat:")
        print(f"  Chat URL       : {librechat['chat_url']}")
        print(f"  Email          : {librechat['email']}")
        print(f"  Username       : {librechat['username']}")
        print(f"  Name           : {librechat['name']}")
        print(f"  Password       : {librechat['password']}")
        print(f"  Email verified : {librechat['email_verified']}")
        print()

    litellm = result.get("litellm")
    if isinstance(litellm, dict):
        models_label = ", ".join(litellm["models"]) if litellm["models"] else "(all models)"
        print("LiteLLM Virtual Key:")
        print(f"  API Base URL   : {litellm['api_url']}")
        print(f"  API Key        : {litellm['api_key']}")
        print(f"  Key Alias      : {litellm['key_alias']}")
        print(f"  User ID        : {litellm['user_id']}")
        print(f"  Models         : {models_label}")
        if litellm.get("max_budget") is not None:
            budget_text = f"${litellm['max_budget']}"
            if litellm.get("budget_duration"):
                budget_text += f" / {litellm['budget_duration']}"
            print(f"  Budget         : {budget_text}")
        if litellm.get("expires"):
            print(f"  Expires        : {litellm['expires']}")
        if litellm.get("rpm_limit") is not None:
            print(f"  RPM Limit      : {litellm['rpm_limit']}")
        if litellm.get("tpm_limit") is not None:
            print(f"  TPM Limit      : {litellm['tpm_limit']}")
        if litellm.get("verified_models") is not None:
            print(f"  Key Verified   : OK ({', '.join(litellm['verified_models'])})")
        print()

    if isinstance(librechat, dict) and isinstance(litellm, dict):
        print("User instructions:")
        print(f"  1. Sign in to {librechat['chat_url']} with the email and password above.")
        print("  2. Select the VibeStation endpoint and paste the API Key when prompted.")
        print(f"  3. For direct OpenAI-compatible API clients, use base URL {litellm['api_url']} with the same API Key.")


def provision_user(config: ProvisionConfig) -> dict[str, Any]:
    if config.dry_run:
        return format_dry_run_plan(config)

    # Preflight checks before mutating any state.
    if config.create_librechat:
        if not config.compose_file.is_file():
            raise ScriptError(f"Compose file not found: {config.compose_file}")
        if shutil.which("docker") is None:
            raise ScriptError("Docker CLI ('docker') was not found in PATH.")

    if config.create_key:
        assert config.master_key is not None
        check_litellm_readiness(config.litellm_url, config.timeout)
        if not config.all_models and config.models:
            available = fetch_litellm_models(config.litellm_url, config.master_key, config.timeout)
            missing = [m for m in config.models if m not in available]
            if missing:
                raise ScriptError(
                    "Requested model(s) are not available in LiteLLM: "
                    f"{', '.join(missing)} (available: {', '.join(available) or 'none'})"
                )

    result: dict[str, Any] = {}
    created_key: str | None = None
    key_response: dict[str, Any] | None = None
    verified_models: list[str] | None = None

    def rollback_key_on_failure(exc: ScriptError) -> ScriptError:
        if created_key is None or config.master_key is None:
            return exc
        try:
            delete_litellm_key(config.litellm_url, config.master_key, created_key, config.timeout)
            rollback_note = "Rolled back the newly created LiteLLM key."
        except ScriptError as rollback_exc:
            rollback_note = (
                f"WARNING: Failed to roll back LiteLLM key (alias={config.key_alias}): {rollback_exc}"
            )
        return ScriptError(f"{exc}\n{rollback_note}")

    # Create and verify the LiteLLM key first because it can be cleanly rolled back via /key/delete
    # if verification or LibreChat user creation fails (e.g. duplicate email/username).
    if config.create_key:
        key_response = generate_litellm_key(config)
        created_key = key_response["key"]
        if not config.skip_verify:
            try:
                verified_models = verify_key_models(config, created_key)
            except ScriptError as exc:
                raise rollback_key_on_failure(exc) from exc

    if config.create_librechat:
        try:
            create_librechat_user(config)
        except ScriptError as exc:
            raise rollback_key_on_failure(exc) from exc

        result["librechat"] = {
            "chat_url": config.chat_url,
            "email": config.email,
            "username": config.username,
            "name": config.name,
            "password": config.password,
            "email_verified": config.email_verified,
        }

    if config.create_key and created_key is not None and key_response is not None:
        result["litellm"] = {
            "api_url": config.api_url,
            "api_key": created_key,
            "key_alias": key_response.get("key_alias", config.key_alias),
            "user_id": key_response.get("user_id", config.user_id),
            "models": [] if config.all_models else config.models,
            "max_budget": config.max_budget,
            "budget_duration": config.budget_duration,
            "duration": config.duration,
            "expires": key_response.get("expires"),
            "rpm_limit": config.rpm_limit,
            "tpm_limit": config.tpm_limit,
            "verified_models": verified_models,
        }

    return result


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        config = resolve_config(args)
        result = provision_user(config)
    except ScriptError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nAborted.", file=sys.stderr)
        return 130

    if config.json_output:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    elif config.dry_run:
        print_human_dry_run(result)
    else:
        print_human_result(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
