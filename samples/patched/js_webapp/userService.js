const path = require("path");
const dbRepo = require("./dbRepo");
const viewRenderer = require("./viewRenderer");
const shellTask = require("./shellTask");

function loadAndRenderSafe(db, el, username, bioHtml, folder) {
    dbRepo.findByNameSafe(db, username);
    viewRenderer.renderBioSafe(el, DOMPurify.sanitize(bioHtml));
    shellTask.listFolderSafe(path.basename(folder));
}

module.exports = { loadAndRenderSafe };
