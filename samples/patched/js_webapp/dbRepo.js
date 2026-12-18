function findByNameSafe(db, username) {
    db.query("SELECT * FROM accounts WHERE name = ?", [username]);
}

module.exports = { findByNameSafe };
