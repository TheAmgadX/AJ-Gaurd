const { exec } = require("child_process");
const fs = require("fs");

function listFolder(folder) {
    exec("ls -la " + folder); // expect: CWE-78
    fs.readFile(folder, () => {}); // expect: CWE-22
}

module.exports = { listFolder };
