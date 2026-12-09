const appPassword = process.env.MONGO_APP_PASSWORD;

if (!appPassword) {
  throw new Error("MONGO_APP_PASSWORD must be set");
}

const appDb = db.getSiblingDB("LibreChat");

appDb.createUser({
  user: "librechat",
  pwd: appPassword,
  roles: [
    { role: "readWrite", db: "LibreChat" }
  ]
});