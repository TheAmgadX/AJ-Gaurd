const userService = require("./userService");

function handleDashboard(req, db, el) {
    const username = req.query.user;
    const bioHtml = req.body.bio;
    const folder = req.params.folder;
    userService.loadAndRender(db, el, username, bioHtml, folder);
}

module.exports = { handleDashboard };
