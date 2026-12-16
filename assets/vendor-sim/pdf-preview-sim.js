/**
 * VulnAcad Local Lab Component: PDF Preview Simulator v2.1.0
 * Pure local educational asset for A03 Supply Chain Integrity verification.
 */
(function () {
    window.VulnAcadPdfPreview = {
        version: '2.1.0',
        supported: ['application/pdf', 'image/png', 'image/jpeg'],
        canPreview: function (mime) {
            return this.supported.indexOf(mime) !== -1;
        }
    };
})();
