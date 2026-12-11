document.addEventListener("DOMContentLoaded", () => {
    // Live UTC clock in top bar
    const utcEl = document.getElementById("zt-utc-clock");
    if (utcEl) {
        const updateClock = () => {
            const now = new Date();
            const hh = String(now.getUTCHours()).padStart(2, "0");
            const mm = String(now.getUTCMinutes()).padStart(2, "0");
            const ss = String(now.getUTCSeconds()).padStart(2, "0");
            utcEl.textContent = `${hh}:${mm}:${ss}`;
        };
        updateClock();
        setInterval(updateClock, 1000);
    }

    // Show/hide password toggle on login
    const toggleBtn = document.getElementById("togglePasswordBtn");
    const pwdInput = document.getElementById("loginPasswordInput");
    if (toggleBtn && pwdInput) {
        toggleBtn.addEventListener("click", () => {
            const isHidden = pwdInput.type === "password";
            pwdInput.type = isHidden ? "text" : "password";
            toggleBtn.innerHTML = isHidden
                ? '<i class="bi bi-eye-slash"></i>'
                : '<i class="bi bi-eye"></i>';
        });
    }
});