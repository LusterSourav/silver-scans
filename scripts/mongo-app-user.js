// Creates (or updates the password of) the MongoDB user the application connects as.
// The user can read and write the forensics database and nothing else, unlike the
// admin root account.
//
// Two callers run this file with mongosh as the admin user:
//   1. MongoDB on its first start with an empty data volume, through
//      /docker-entrypoint-initdb.d (see docker-compose.yml).
//   2. "make mongo-app-user" for installs that already have data (scripts/setup.sh).
// MONGO_APP_USER and MONGO_APP_PASSWORD come from the environment, never from this file.
const name = process.env.MONGO_APP_USER || 'silverscan_app';
const pwd = process.env.MONGO_APP_PASSWORD || '';
if (!pwd) {
  print('MONGO_APP_PASSWORD is empty, no application user created');
} else {
  const target = db.getSiblingDB('forensics');
  const roles = [{ role: 'readWrite', db: 'forensics' }];
  if (target.getUser(name)) {
    target.updateUser(name, { pwd: pwd, roles: roles });
  } else {
    target.createUser({ user: name, pwd: pwd, roles: roles });
  }
  print('application user ' + name + ' ready on forensics');
}
