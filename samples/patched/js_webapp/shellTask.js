const { execFile } = require("child_process");
const fs = require("fs");
const path = require("path");

function listFolderSafe(folder) {
    execFile("ls", ["-la", folder]);
    fs.readFile(path.join("/srv/uploads", folder), () => {});
}

module.exports = { listFolderSafe };
