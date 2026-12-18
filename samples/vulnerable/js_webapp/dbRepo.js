function findByName(db, username) {
    db.query(`SELECT * FROM accounts WHERE name = '${username}'`); // expect: CWE-89
}

module.exports = { findByName };
