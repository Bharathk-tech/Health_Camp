/* Smart Community Health Camp Management System - Client JS */

document.addEventListener("DOMContentLoaded", () => {
  // 1. Mobile sidebar toggle
  const sidebar = document.getElementById("appSidebar");
  const backdrop = document.getElementById("sidebarBackdrop");
  const toggleBtn = document.getElementById("sidebarToggle");

  const closeSidebar = () => {
    sidebar?.classList.remove("open");
    backdrop?.classList.remove("show");
  };

  toggleBtn?.addEventListener("click", () => {
    sidebar?.classList.toggle("open");
    backdrop?.classList.toggle("show");
  });

  backdrop?.addEventListener("click", closeSidebar);

  // 2. Landing navbar scroll shadow
  const landingNav = document.querySelector(".landing-nav");
  if (landingNav) {
    window.addEventListener("scroll", () => {
      landingNav.classList.toggle("scrolled", window.scrollY > 24);
    });
  }

  // 3. Auto-dismiss non-danger flash alerts after 5.5s
  document.querySelectorAll(".alert[data-auto-dismiss='true']").forEach((el) => {
    setTimeout(() => {
      try {
        const bsAlert = bootstrap.Alert.getOrCreateInstance(el);
        bsAlert.close();
      } catch (_err) {
        el.remove();
      }
    }, 5500);
  });

  // 4. Bootstrap form validation
  document.querySelectorAll("form.needs-validation").forEach((form) => {
    form.addEventListener("submit", (event) => {
      if (!form.checkValidity()) {
        event.preventDefault();
        event.stopPropagation();
      }
      form.classList.add("was-validated");
    });
  });

  // 5. Generic delete confirmation modal wiring
  const confirmModalEl = document.getElementById("confirmDeleteModal");
  if (confirmModalEl) {
    const confirmForm = confirmModalEl.querySelector("#confirmDeleteForm");
    const confirmText = confirmModalEl.querySelector("#confirmDeleteMessage");
    confirmModalEl.addEventListener("show.bs.modal", (event) => {
      const trigger = event.relatedTarget;
      if (!trigger) return;
      const actionUrl = trigger.getAttribute("data-action");
      const label = trigger.getAttribute("data-label") || "this record";
      if (confirmForm && actionUrl) confirmForm.setAttribute("action", actionUrl);
      if (confirmText) confirmText.textContent = `Are you sure you want to permanently delete ${label}? This action cannot be undone.`;
    });
  }

  // 6. Auto-calculate age from Date of Birth on patient form
  const dobInput = document.getElementById("patientDob");
  const ageInput = document.getElementById("patientAge");
  if (dobInput && ageInput) {
    dobInput.addEventListener("change", () => {
      if (!dobInput.value) return;
      const dob = new Date(dobInput.value);
      const today = new Date();
      let age = today.getFullYear() - dob.getFullYear();
      const m = today.getMonth() - dob.getMonth();
      if (m < 0 || (m === 0 && today.getDate() < dob.getDate())) {
        age--;
      }
      if (age >= 0 && age <= 130) {
        ageInput.value = age;
      }
    });
  }

  // 7. Password visibility toggle
  document.querySelectorAll("[data-toggle-password]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = document.querySelector(btn.getAttribute("data-toggle-password"));
      if (!target) return;
      const isPassword = target.type === "password";
      target.type = isPassword ? "text" : "password";
      const icon = btn.querySelector("i");
      if (icon) {
        icon.classList.toggle("fa-eye", !isPassword);
        icon.classList.toggle("fa-eye-slash", isPassword);
      }
    });
  });

  // 8. Fill medicine distribution preview (available stock & estimated cost)
  const distMedSelect = document.getElementById("distMedicineSelect");
  const distQtyInput = document.getElementById("distQuantityInput");
  const distPreview = document.getElementById("distStockPreview");
  const updateDistPreview = () => {
    if (!distMedSelect || !distPreview) return;
    const opt = distMedSelect.options[distMedSelect.selectedIndex];
    if (!opt || !opt.value) {
      distPreview.textContent = "Select a medicine to view available batch stock and unit price.";
      return;
    }
    const stock = Number(opt.dataset.stock || 0);
    const unit = opt.dataset.unit || "units";
    const price = Number(opt.dataset.price || 0);
    const expiry = opt.dataset.expiry || "";
    const qty = Number(distQtyInput?.value || 0);
    const total = (price * Math.max(qty, 0)).toFixed(2);
    if (distQtyInput) {
      distQtyInput.max = String(stock);
    }
    distPreview.innerHTML =
      `Available: <strong>${stock} ${unit}</strong> &bull; Expiry: <strong>${expiry}</strong> &bull; Unit Price: <strong>₹${price.toFixed(2)}</strong>` +
      (qty > 0 ? ` &bull; Est. Total: <strong class="text-primary">₹${total}</strong>` : "");
    distPreview.classList.toggle("text-danger", qty > stock);
  };
  distMedSelect?.addEventListener("change", updateDistPreview);
  distQtyInput?.addEventListener("input", updateDistPreview);
});

// Helper: Print an individual clinical health record cleanly
window.printRecordById = function (elementId) {
  const source = document.getElementById(elementId);
  if (!source) return;
  let mount = document.getElementById("recordPrintMount");
  if (!mount) {
    mount = document.createElement("div");
    mount.id = "recordPrintMount";
    document.body.appendChild(mount);
  }
  mount.innerHTML = source.innerHTML;
  document.body.classList.add("printing-record");
  window.print();
  setTimeout(() => {
    document.body.classList.remove("printing-record");
    mount.innerHTML = "";
  }, 300);
};
