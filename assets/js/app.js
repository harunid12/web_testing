document.addEventListener('DOMContentLoaded', function () {
    var toggleBtn = document.getElementById('sidebarToggle');
    var sidebar = document.getElementById('vaSidebar');
    if (toggleBtn && sidebar) {
        toggleBtn.addEventListener('click', function () {
            sidebar.classList.toggle('show');
        });
    }

    // Payload quick-fill buttons for testing forms
    document.querySelectorAll('[data-fill-target]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            var targetSel = btn.getAttribute('data-fill-target');
            var val = btn.getAttribute('data-fill-value') || '';
            var input = document.querySelector(targetSel);
            if (input) {
                input.value = val;
                input.focus();
            }
        });
    });

    // Copy code button support
    document.querySelectorAll('[data-copy-target]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            var target = document.querySelector(btn.getAttribute('data-copy-target'));
            if (!target) return;
            navigator.clipboard.writeText(target.innerText).then(function () {
                var orig = btn.innerHTML;
                btn.innerHTML = '<i class="bi bi-check2 me-1"></i>Tersalin';
                setTimeout(function () { btn.innerHTML = orig; }, 1500);
            });
        });
    });
});
