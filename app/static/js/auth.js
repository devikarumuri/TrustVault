/* Client-side UX helpers for TrustVault authentication forms. */

document.addEventListener("DOMContentLoaded", () => {
  const toggleButtons = document.querySelectorAll(".password-toggle-btn");

  toggleButtons.forEach((button) => {
    button.addEventListener("click", () => {
      const targetSelector = button.getAttribute("data-target");
      if (!targetSelector) {
        return;
      }

      const input = document.querySelector(targetSelector);
      if (!input) {
        return;
      }

      const isCurrentlyHidden = input.getAttribute("type") === "password";
      input.setAttribute("type", isCurrentlyHidden ? "text" : "password");
      button.setAttribute("aria-pressed", String(isCurrentlyHidden));
      button.setAttribute(
        "aria-label",
        isCurrentlyHidden ? "Hide password" : "Show password"
      );

      const showIcon = button.querySelector(".icon-eye");
      const hideIcon = button.querySelector(".icon-eye-slash");
      if (showIcon && hideIcon) {
        showIcon.classList.toggle("d-none", isCurrentlyHidden);
        hideIcon.classList.toggle("d-none", !isCurrentlyHidden);
      }
    });
  });
});
