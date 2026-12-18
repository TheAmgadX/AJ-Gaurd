const dbRepo = require("./dbRepo");
const viewRenderer = require("./viewRenderer");
const shellTask = require("./shellTask");

function loadAndRender(db, el, username, bioHtml, folder) {
    dbRepo.findByName(db, username);
    viewRenderer.renderBio(el, bioHtml);
    shellTask.listFolder(folder);
}

module.exports = { loadAndRender };
