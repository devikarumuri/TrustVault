/* Client-side UX helpers for TrustVault document upload and deletion. */

document.addEventListener("DOMContentLoaded", () => {
  const uploadForms = document.querySelectorAll(".upload-progress-form");
  uploadForms.forEach((form) => {
    form.addEventListener("submit", () => {
      const progressBox = form.querySelector(".upload-progress-container");
      const submitBtn = form.querySelector(".upload-submit-btn");
      if (progressBox) {
        progressBox.classList.remove("d-none");
      }
      if (submitBtn) {
        submitBtn.setAttribute("disabled", "disabled");
      }
    });
  });

  const deleteForms = document.querySelectorAll(".delete-document-form");
  deleteForms.forEach((form) => {
    form.addEventListener("submit", (event) => {
      const docTitle = form.getAttribute("data-doc-title") || "this document";
      const confirmed = window.confirm(
        `Permanently delete "${docTitle}"? This removes the stored file immediately.`
      );
      if (!confirmed) {
        event.preventDefault();
      }
    });
  });

  const revokeForms = document.querySelectorAll(".revoke-permission-form");
  revokeForms.forEach((form) => {
    form.addEventListener("submit", (event) => {
      const recipient = form.getAttribute("data-recipient-email") || "this user";
      const confirmed = window.confirm(
        `Immediately revoke access for "${recipient}"? Subsequent requests will be denied.`
      );
      if (!confirmed) {
        event.preventDefault();
      }
    });
  });

  const shareModalBtns = document.querySelectorAll(".open-share-modal-btn");
  const quickShareForm = document.getElementById("quickShareModalForm");
  const quickShareTitle = document.getElementById("quickShareDocTitle");
  shareModalBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      const shareUrl = btn.getAttribute("data-share-url");
      const docTitle = btn.getAttribute("data-doc-title") || "Document";
      if (quickShareForm && shareUrl) {
        quickShareForm.setAttribute("action", shareUrl);
      }
      if (quickShareTitle) {
        quickShareTitle.textContent = docTitle;
      }
    });
  });

  const userPickers = document.querySelectorAll(".user-email-picker");
  userPickers.forEach((picker) => {
    picker.addEventListener("change", () => {
      const targetSelector = picker.getAttribute("data-email-target");
      if (!targetSelector) {
        return;
      }
      const emailInput = document.querySelector(targetSelector);
      if (emailInput && picker.value) {
        emailInput.value = picker.value;
      }
    });
  });
});
