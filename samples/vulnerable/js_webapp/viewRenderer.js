function renderBio(el, bioHtml) {
    el.innerHTML = bioHtml; // expect: CWE-79
}

module.exports = { renderBio };
