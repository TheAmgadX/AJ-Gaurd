const userService = require("./userService");

function handleDashboardSafe(req, db, el) {
    const username = req.query.user;
    const bioHtml = req.body.bio;
    const folder = req.params.folder;
    userService.loadAndRenderSafe(db, el, username, bioHtml, folder);
}

module.exports = { handleDashboardSafe };
