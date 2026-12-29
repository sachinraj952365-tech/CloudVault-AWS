(function () {
  "use strict";

  const ALLOWED_EXTENSIONS = [".txt", ".pdf", ".png", ".jpg", ".jpeg"];
  const MAX_BYTES = 5 * 1024 * 1024;
  const PREFS_KEY = "cloudvault_prefs_v1";

  const defaultPrefs = {
    theme: window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light",
    viewMode: "table",
    defaultSort: "dept-asc"
  };

  function loadPrefs() {
    try {
      const saved = JSON.parse(localStorage.getItem(PREFS_KEY) || "{}");
      return Object.assign({}, defaultPrefs, saved);
    } catch (_) {
      return Object.assign({}, defaultPrefs);
    }
  }

  function savePrefs(prefs) {
    try {
      localStorage.setItem(PREFS_KEY, JSON.stringify(prefs));
    } catch (_) {
      // Ignore storage quota / privacy mode errors
    }
  }

  let prefs = loadPrefs();
  let activeView = "dashboard";
  let pendingDeleteForm = null;
  let lastFocusedEl = null;
  let previewObjectUrl = null;

  function applyTheme(theme) {
    const resolved = theme === "dark" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", resolved);
    const themeLabel = document.getElementById("themeBtnLabel");
    const sunIcon = document.getElementById("iconSun");
    const moonIcon = document.getElementById("iconMoon");
    const settingsTheme = document.getElementById("settingTheme");
    if (themeLabel) themeLabel.textContent = resolved === "dark" ? "Light Mode" : "Dark Mode";
    if (sunIcon && moonIcon) {
      sunIcon.style.display = resolved === "dark" ? "block" : "none";
      moonIcon.style.display = resolved === "dark" ? "none" : "block";
    }
    if (settingsTheme) settingsTheme.value = resolved;
  }

  function formatBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n < 1024) return n + " B";
    if (n < 1024 * 1024) return (n / 1024).toFixed(1).replace(/\.0$/, "") + " KB";
    return (n / (1024 * 1024)).toFixed(2).replace(/\.00$/, "") + " MB";
  }

  function getExt(filename) {
    const idx = (filename || "").lastIndexOf(".");
    return idx >= 0 ? filename.slice(idx).toLowerCase() : "";
  }

  function showToast(message, type) {
    const region = document.getElementById("toastRegion");
    if (!region) return;
    const toast = document.createElement("div");
    toast.className = "toast " + (type === "error" ? "is-error" : "is-success");
    toast.setAttribute("role", type === "error" ? "alert" : "status");

    const msgSpan = document.createElement("span");
    msgSpan.className = "toast-msg";
    msgSpan.textContent = message;

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "toast-close";
    closeBtn.setAttribute("aria-label", "Dismiss notification");
    closeBtn.innerHTML = "&times;";
    closeBtn.addEventListener("click", () => toast.remove());

    toast.appendChild(msgSpan);
    toast.appendChild(closeBtn);
    region.appendChild(toast);

    window.setTimeout(() => {
      if (toast.parentNode) toast.remove();
    }, 4500);
  }

  function setView(viewName) {
    activeView = viewName;
    const kpiSection = document.getElementById("sectionDashboard");
    const uploadSection = document.getElementById("sectionUpload");
    const filesSection = document.getElementById("sectionFiles");
    const settingsSection = document.getElementById("sectionSettings");
    const titleEl = document.getElementById("topbarTitle");
    const subtitleEl = document.getElementById("topbarSubtitle");

    const titles = {
      dashboard: ["Academic Storage Dashboard", "Overview, quick upload, and organized study materials"],
      files: ["My Files", "Browse, search, filter, and manage stored academic notes"],
      upload: ["Upload Files", "Add new PDFs, notes, or images organized by department and semester"],
      settings: ["Workspace Settings", "Customize appearance, layout defaults, and inspect system configuration"]
    };

    if (kpiSection) kpiSection.hidden = !(viewName === "dashboard");
    if (uploadSection) uploadSection.hidden = !(viewName === "dashboard" || viewName === "upload");
    if (filesSection) filesSection.hidden = !(viewName === "dashboard" || viewName === "files");
    if (settingsSection) settingsSection.hidden = !(viewName === "settings");

    if (titleEl && subtitleEl && titles[viewName]) {
      titleEl.textContent = titles[viewName][0];
      subtitleEl.textContent = titles[viewName][1];
    }

    document.querySelectorAll(".js-nav-view").forEach((btn) => {
      btn.classList.toggle("is-active", btn.getAttribute("data-view") === viewName);
    });

    closeMobileSidebar();
  }

  function openMobileSidebar() {
    const sidebar = document.getElementById("sidebar");
    const backdrop = document.getElementById("sidebarBackdrop");
    if (sidebar) sidebar.classList.add("is-open");
    if (backdrop) backdrop.classList.add("is-open");
  }

  function closeMobileSidebar() {
    const sidebar = document.getElementById("sidebar");
    const backdrop = document.getElementById("sidebarBackdrop");
    if (sidebar) sidebar.classList.remove("is-open");
    if (backdrop) backdrop.classList.remove("is-open");
  }

  function computeDashboardAndSidebarStats() {
    const rows = Array.from(document.querySelectorAll("#tableBody tr[data-id]"));
    let totalBytes = 0;
    let pdfCount = 0;
    let pdfBytes = 0;
    let imgCount = 0;
    let imgBytes = 0;
    let txtBytes = 0;
    const deptCounts = {};
    const deptSet = new Set();

    rows.forEach((row) => {
      const size = Number(row.getAttribute("data-size")) || 0;
      const ext = (row.getAttribute("data-ext") || "").toLowerCase();
      const dept = row.getAttribute("data-dept") || "";
      totalBytes += size;
      if (dept) {
        deptSet.add(dept);
        deptCounts[dept] = (deptCounts[dept] || 0) + 1;
      }
      if (ext === ".pdf") {
        pdfCount += 1;
        pdfBytes += size;
      } else if (ext === ".png" || ext === ".jpg" || ext === ".jpeg") {
        imgCount += 1;
        imgBytes += size;
      } else {
        txtBytes += size;
      }
    });

    const elTotalFiles = document.getElementById("kpiTotalFiles");
    const elTotalDepts = document.getElementById("kpiTotalDepts");
    const elTotalStorage = document.getElementById("kpiTotalStorage");
    const elTotalBytesSub = document.getElementById("kpiTotalBytesSub");
    const elPdfCount = document.getElementById("kpiPdfCount");
    const elPdfSize = document.getElementById("kpiPdfSize");
    const elImgCount = document.getElementById("kpiImgCount");
    const elImgSize = document.getElementById("kpiImgSize");

    if (elTotalFiles) elTotalFiles.textContent = String(rows.length);
    if (elTotalDepts) {
      const dc = deptSet.size;
      elTotalDepts.textContent = dc === 1 ? "Across 1 department" : "Across " + dc + " departments";
    }
    if (elTotalStorage) elTotalStorage.textContent = formatBytes(totalBytes);
    if (elTotalBytesSub) elTotalBytesSub.textContent = totalBytes.toLocaleString() + " bytes total";
    if (elPdfCount) elPdfCount.textContent = String(pdfCount);
    if (elPdfSize) elPdfSize.textContent = formatBytes(pdfBytes) + " in PDFs";
    if (elImgCount) elImgCount.textContent = String(imgCount);
    if (elImgSize) elImgSize.textContent = formatBytes(imgBytes) + " in images";

    // Formatted sizes in table and grid cells
    document.querySelectorAll(".js-format-size").forEach((el) => {
      const raw = Number(el.getAttribute("data-bytes")) || 0;
      el.textContent = formatBytes(raw);
    });

    // Sidebar department counts
    const allCountBadge = document.getElementById("deptCountAll");
    if (allCountBadge) allCountBadge.textContent = String(rows.length);

    document.querySelectorAll(".js-dept-filter[data-dept]").forEach((btn) => {
      const dept = btn.getAttribute("data-dept");
      if (!dept || dept === "ALL") return;
      const badge = btn.querySelector(".dept-count");
      if (badge) badge.textContent = String(deptCounts[dept] || 0);
    });

    // Sidebar storage widget
    const sidebarStorageUsed = document.getElementById("sidebarStorageUsed");
    const sidebarStorageFiles = document.getElementById("sidebarStorageFiles");
    const segPdf = document.getElementById("segPdf");
    const segImg = document.getElementById("segImg");
    const segTxt = document.getElementById("segTxt");

    if (sidebarStorageUsed) sidebarStorageUsed.textContent = formatBytes(totalBytes) + " used";
    if (sidebarStorageFiles) {
      const maxFiles = sidebarStorageFiles.getAttribute("data-max-files");
      sidebarStorageFiles.textContent = maxFiles
        ? rows.length + " / " + maxFiles + " files"
        : rows.length + (rows.length === 1 ? " file" : " files");
    }

    if (segPdf && segImg && segTxt) {
      if (totalBytes > 0) {
        segPdf.style.width = ((pdfBytes / totalBytes) * 100).toFixed(1) + "%";
        segImg.style.width = ((imgBytes / totalBytes) * 100).toFixed(1) + "%";
        segTxt.style.width = ((txtBytes / totalBytes) * 100).toFixed(1) + "%";
      } else {
        segPdf.style.width = "0%";
        segImg.style.width = "0%";
        segTxt.style.width = "0%";
      }
    }
  }

  function applyLayoutMode(mode) {
    const resolved = mode === "grid" ? "grid" : "table";
    prefs.viewMode = resolved;
    savePrefs(prefs);

    const tableWrap = document.getElementById("tableWrap");
    const gridWrap = document.getElementById("gridContainer");
    const btnTable = document.getElementById("btnViewTable");
    const btnGrid = document.getElementById("btnViewGrid");
    const settingView = document.getElementById("settingViewMode");

    if (tableWrap) tableWrap.hidden = resolved !== "table";
    if (gridWrap) gridWrap.hidden = resolved !== "grid";
    if (btnTable) btnTable.classList.toggle("is-active", resolved === "table");
    if (btnGrid) btnGrid.classList.toggle("is-active", resolved === "grid");
    if (settingView) settingView.value = resolved;
  }

  function applyFiltersAndSort() {
    const searchInput = document.getElementById("searchInput");
    const deptSelect = document.getElementById("filterDept");
    const semSelect = document.getElementById("filterSem");
    const sortSelect = document.getElementById("sortSelect");

    const query = (searchInput ? searchInput.value : "").trim().toLowerCase();
    const dept = deptSelect ? deptSelect.value : "ALL";
    const sem = semSelect ? semSelect.value : "ALL";
    const sortBy = sortSelect ? sortSelect.value : prefs.defaultSort;

    const tableBody = document.getElementById("tableBody");
    const gridWrap = document.getElementById("gridContainer");
    if (!tableBody || !gridWrap) return;

    const tableRows = Array.from(tableBody.querySelectorAll("tr[data-id]"));
    const gridCards = Array.from(gridWrap.querySelectorAll("article[data-id]"));

    const comparator = (a, b) => {
      const nameA = (a.getAttribute("data-name") || "").toLowerCase();
      const nameB = (b.getAttribute("data-name") || "").toLowerCase();
      const sizeA = Number(a.getAttribute("data-size")) || 0;
      const sizeB = Number(b.getAttribute("data-size")) || 0;
      const deptA = a.getAttribute("data-dept") || "";
      const deptB = b.getAttribute("data-dept") || "";
      const semA = a.getAttribute("data-sem") || "";
      const semB = b.getAttribute("data-sem") || "";

      switch (sortBy) {
        case "name-asc":
          return nameA.localeCompare(nameB);
        case "name-desc":
          return nameB.localeCompare(nameA);
        case "size-desc":
          return sizeB - sizeA;
        case "size-asc":
          return sizeA - sizeB;
        case "sem-asc":
          return semA.localeCompare(semB) || nameA.localeCompare(nameB);
        case "dept-asc":
        default:
          return deptA.localeCompare(deptB) || semA.localeCompare(semB) || nameA.localeCompare(nameB);
      }
    };

    tableRows.sort(comparator).forEach((el) => tableBody.appendChild(el));
    gridCards.sort(comparator).forEach((el) => gridWrap.appendChild(el));

    let visibleCount = 0;
    let visibleBytes = 0;

    const matches = (el) => {
      const eDept = el.getAttribute("data-dept") || "";
      const eSem = el.getAttribute("data-sem") || "";
      const eName = (el.getAttribute("data-name") || "").toLowerCase();
      const haystack = (eDept + " " + eSem + " " + eName).toLowerCase();
      const okQuery = !query || haystack.includes(query);
      const okDept = dept === "ALL" || eDept === dept;
      const okSem = sem === "ALL" || eSem === sem;
      return okQuery && okDept && okSem;
    };

    tableRows.forEach((row) => {
      const show = matches(row);
      row.hidden = !show;
      if (show) {
        visibleCount += 1;
        visibleBytes += Number(row.getAttribute("data-size")) || 0;
      }
    });

    gridCards.forEach((card) => {
      card.hidden = !matches(card);
    });

    // Update sidebar active dept pill
    document.querySelectorAll(".js-dept-filter").forEach((btn) => {
      btn.classList.toggle("is-active", (btn.getAttribute("data-dept") || "ALL") === dept);
    });

    const visibleSummary = document.getElementById("visibleSummary");
    if (visibleSummary) {
      visibleSummary.textContent =
        visibleCount + (visibleCount === 1 ? " file shown" : " files shown") + " · " + formatBytes(visibleBytes);
    }

    const activePill = document.getElementById("activeFilterPill");
    if (activePill) {
      const parts = [];
      if (dept !== "ALL") parts.push(dept);
      if (sem !== "ALL") parts.push(sem);
      if (query) parts.push('"' + query + '"');
      if (parts.length > 0) {
        activePill.textContent = "Filtered: " + parts.join(" · ");
        activePill.hidden = false;
      } else {
        activePill.hidden = true;
      }
    }

    const emptyState = document.getElementById("emptyState");
    const tableWrap = document.getElementById("tableWrap");
    if (emptyState && tableWrap) {
      const isEmpty = visibleCount === 0;
      emptyState.hidden = !isEmpty;
      if (isEmpty) {
        tableWrap.hidden = true;
        gridWrap.hidden = true;
      } else {
        tableWrap.hidden = prefs.viewMode !== "table";
        gridWrap.hidden = prefs.viewMode !== "grid";
      }
    }
  }

  function clearFileSelection() {
    const fileInput = document.getElementById("fileInput");
    const preview = document.getElementById("filePreview");
    const validationMsg = document.getElementById("validationMsg");
    if (fileInput) fileInput.value = "";
    if (preview) preview.hidden = true;
    if (validationMsg) {
      validationMsg.hidden = true;
      validationMsg.textContent = "";
    }
    if (previewObjectUrl) {
      URL.revokeObjectURL(previewObjectUrl);
      previewObjectUrl = null;
    }
  }

  function validateFile(file) {
    if (!file) {
      return "Please select a file to upload.";
    }
    const ext = getExt(file.name);
    if (!ALLOWED_EXTENSIONS.includes(ext)) {
      return "Invalid file type (" + (ext || "unknown") + "). Choose a TXT, PDF, PNG, or JPG file.";
    }
    if (file.size > MAX_BYTES) {
      return "File is too large (" + formatBytes(file.size) + "). Maximum allowed size is 5 MB.";
    }
    return null;
  }

  function renderSelectedFile(file) {
    const preview = document.getElementById("filePreview");
    const previewThumb = document.getElementById("previewThumb");
    const previewName = document.getElementById("previewName");
    const previewSize = document.getElementById("previewSize");
    const validationMsg = document.getElementById("validationMsg");

    if (previewObjectUrl) {
      URL.revokeObjectURL(previewObjectUrl);
      previewObjectUrl = null;
    }

    if (!file) {
      if (preview) preview.hidden = true;
      if (validationMsg) validationMsg.hidden = true;
      return;
    }

    const error = validateFile(file);
    if (validationMsg) {
      if (error) {
        validationMsg.textContent = error;
        validationMsg.hidden = false;
      } else {
        validationMsg.hidden = true;
        validationMsg.textContent = "";
      }
    }

    if (preview && previewName && previewSize && previewThumb) {
      previewName.textContent = file.name;
      previewSize.textContent = formatBytes(file.size) + " · " + (getExt(file.name).slice(1).toUpperCase() || "FILE");

      const ext = getExt(file.name);
      previewThumb.innerHTML = "";
      if ([".png", ".jpg", ".jpeg"].includes(ext)) {
        const img = document.createElement("img");
        previewObjectUrl = URL.createObjectURL(file);
        img.src = previewObjectUrl;
        img.alt = "Selected image preview";
        img.style.width = "100%";
        img.style.height = "100%";
        img.style.objectFit = "cover";
        img.style.borderRadius = "6px";
        previewThumb.appendChild(img);
      } else {
        previewThumb.innerHTML =
          '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>';
      }
      preview.hidden = false;
    }
  }

  function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    if (meta && meta.getAttribute("content")) return meta.getAttribute("content");
    const input = document.querySelector('input[name="csrf_token"]');
    return input ? input.value : "";
  }

  function syncFromHtmlResponse(htmlText) {
    const parser = new DOMParser();
    const doc = parser.parseFromString(htmlText, "text/html");

    const newTableBody = doc.getElementById("tableBody");
    const curTableBody = document.getElementById("tableBody");
    if (newTableBody && curTableBody) {
      curTableBody.innerHTML = newTableBody.innerHTML;
    }

    const newGrid = doc.getElementById("gridContainer");
    const curGrid = document.getElementById("gridContainer");
    if (newGrid && curGrid) {
      curGrid.innerHTML = newGrid.innerHTML;
    }

    const newMeta = doc.querySelector('meta[name="csrf-token"]');
    const curMeta = document.querySelector('meta[name="csrf-token"]');
    if (newMeta && curMeta) {
      curMeta.setAttribute("content", newMeta.getAttribute("content") || "");
    }
    const freshToken = (newMeta && newMeta.getAttribute("content")) || "";
    if (freshToken) {
      document.querySelectorAll('input[name="csrf_token"]').forEach((el) => {
        el.value = freshToken;
      });
    }

    const newReserved = doc.getElementById("sidebarStorageReserved");
    const curReserved = document.getElementById("sidebarStorageReserved");
    if (newReserved && curReserved) {
      curReserved.setAttribute("data-bytes", newReserved.getAttribute("data-bytes") || "0");
    }

    const newAvail = doc.getElementById("sidebarStorageAvailable");
    const curAvail = document.getElementById("sidebarStorageAvailable");
    if (newAvail && curAvail) {
      curAvail.setAttribute("data-bytes", newAvail.getAttribute("data-bytes") || "0");
    }

    const newFilesMeta = doc.getElementById("sidebarStorageFiles");
    const curFilesMeta = document.getElementById("sidebarStorageFiles");
    if (newFilesMeta && curFilesMeta) {
      curFilesMeta.textContent = newFilesMeta.textContent;
    }

    computeDashboardAndSidebarStats();
    applyFiltersAndSort();
    bindRowDeleteButtons();
  }

  function bindUploadSection() {
    const dropzone = document.getElementById("dropzone");
    const browseBtn = document.getElementById("browseBtn");
    const fileInput = document.getElementById("fileInput");
    const clearBtn = document.getElementById("clearFileBtn");
    const uploadForm = document.getElementById("uploadForm");
    const submitBtn = document.getElementById("uploadSubmitBtn");
    const progressWrap = document.getElementById("uploadProgressWrap");
    const progressFill = document.getElementById("uploadProgressFill");
    const progressPct = document.getElementById("uploadProgressPct");
    const validationMsg = document.getElementById("validationMsg");

    if (!uploadForm || !fileInput) return;

    if (browseBtn) {
      browseBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        fileInput.click();
      });
    }

    if (dropzone) {
      dropzone.addEventListener("click", () => fileInput.click());
      dropzone.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          fileInput.click();
        }
      });

      ["dragenter", "dragover"].forEach((evtName) => {
        dropzone.addEventListener(evtName, (e) => {
          e.preventDefault();
          dropzone.classList.add("is-dragover");
        });
      });

      ["dragleave", "drop"].forEach((evtName) => {
        dropzone.addEventListener(evtName, (e) => {
          e.preventDefault();
          dropzone.classList.remove("is-dragover");
        });
      });

      dropzone.addEventListener("drop", (e) => {
        const files = e.dataTransfer && e.dataTransfer.files;
        if (!files || !files.length) return;
        try {
          const dt = new DataTransfer();
          dt.items.add(files[0]);
          fileInput.files = dt.files;
        } catch (_) {
          // Older browsers fallback
        }
        renderSelectedFile(files[0]);
      });
    }

    fileInput.addEventListener("change", () => {
      renderSelectedFile(fileInput.files && fileInput.files[0]);
    });

    if (clearBtn) {
      clearBtn.addEventListener("click", clearFileSelection);
    }

    uploadForm.addEventListener("submit", (e) => {
      e.preventDefault();
      const file = fileInput.files && fileInput.files[0];
      const err = validateFile(file);
      if (err) {
        if (validationMsg) {
          validationMsg.textContent = err;
          validationMsg.hidden = false;
        }
        showToast(err, "error");
        return;
      }

      const formData = new FormData(uploadForm);
      const dept = formData.get("department");
      const sem = formData.get("semester");

      if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.dataset.origHtml = submitBtn.innerHTML;
        submitBtn.innerHTML =
          '<svg class="spin" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M21 12a9 9 0 1 1-6.219-8.56"/></svg> Uploading…';
      }
      if (progressWrap && progressFill && progressPct) {
        progressWrap.hidden = false;
        progressFill.style.width = "0%";
        progressPct.textContent = "0%";
      }

      const xhr = new XMLHttpRequest();
      xhr.open("POST", uploadForm.action, true);
      const csrfToken = getCsrfToken();
      if (csrfToken) {
        xhr.setRequestHeader("X-CSRFToken", csrfToken);
      }

      if (xhr.upload && progressFill && progressPct) {
        xhr.upload.onprogress = (ev) => {
          if (ev.lengthComputable) {
            const pct = Math.min(100, Math.round((ev.loaded / ev.total) * 100));
            progressFill.style.width = pct + "%";
            progressPct.textContent = pct + "%";
          }
        };
      }

      const resetUploadUi = () => {
        if (submitBtn) {
          submitBtn.disabled = false;
          if (submitBtn.dataset.origHtml) submitBtn.innerHTML = submitBtn.dataset.origHtml;
        }
        if (progressWrap) {
          window.setTimeout(() => {
            progressWrap.hidden = true;
          }, 400);
        }
      };

      xhr.onload = () => {
        resetUploadUi();
        if (xhr.status >= 200 && xhr.status < 300) {
          syncFromHtmlResponse(xhr.responseText);
          clearFileSelection();
          if (window.location.search) {
            window.history.replaceState(null, "", "/");
          }
          showToast('Uploaded "' + file.name + '" to ' + dept + " / Sem" + sem + ".", "success");
        } else {
          const msg =
            xhr.status === 413
              ? "File exceeds the 5 MiB upload size limit."
              : (xhr.responseText && xhr.responseText.replace(/<[^>]+>/g, " ").trim()) ||
                "Upload failed (HTTP " + xhr.status + ").";
          if (validationMsg) {
            validationMsg.textContent = msg;
            validationMsg.hidden = false;
          }
          showToast(msg, "error");
        }
      };

      xhr.onerror = () => {
        resetUploadUi();
        const msg = "Network error while uploading file.";
        if (validationMsg) {
          validationMsg.textContent = msg;
          validationMsg.hidden = false;
        }
        showToast(msg, "error");
      };

      xhr.send(formData);
    });
  }

  function openDeleteModal(form, triggerBtn) {
    const modal = document.getElementById("deleteModal");
    const modalFile = document.getElementById("modalFileName");
    const cancelBtn = document.getElementById("modalCancelBtn");
    if (!modal || !modalFile) return;

    pendingDeleteForm = form;
    lastFocusedEl = triggerBtn || document.activeElement;
    const name = form.getAttribute("data-filename") || "this file";
    const dept = form.getAttribute("data-dept") || "";
    const sem = form.getAttribute("data-sem") || "";
    modalFile.textContent = name + (dept || sem ? " (" + dept + " / " + sem + ")" : "");

    modal.hidden = false;
    if (cancelBtn) cancelBtn.focus();
  }

  function closeDeleteModal() {
    const modal = document.getElementById("deleteModal");
    if (modal) modal.hidden = true;
    pendingDeleteForm = null;
    if (lastFocusedEl && typeof lastFocusedEl.focus === "function") {
      lastFocusedEl.focus();
    }
    lastFocusedEl = null;
  }

  function bindRowDeleteButtons() {
    document.querySelectorAll(".js-delete-form").forEach((form) => {
      if (form.dataset.bound === "1") return;
      form.dataset.bound = "1";
      form.addEventListener("submit", (e) => {
        e.preventDefault();
        const btn = form.querySelector("button");
        openDeleteModal(form, btn);
      });
    });
  }

  function bindDeleteModal() {
    const modal = document.getElementById("deleteModal");
    const cancelBtn = document.getElementById("modalCancelBtn");
    const confirmBtn = document.getElementById("modalConfirmBtn");

    if (cancelBtn) cancelBtn.addEventListener("click", closeDeleteModal);
    if (modal) {
      modal.addEventListener("click", (e) => {
        if (e.target === modal) closeDeleteModal();
      });
    }

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        if (modal && !modal.hidden) closeDeleteModal();
        closeMobileSidebar();
      }
    });

    if (confirmBtn) {
      confirmBtn.addEventListener("click", async () => {
        if (!pendingDeleteForm) return;
        const formToSubmit = pendingDeleteForm;
        const deletedName = formToSubmit.getAttribute("data-filename") || "file";
        const origHtml = confirmBtn.innerHTML;
        confirmBtn.disabled = true;
        confirmBtn.innerHTML =
          '<svg class="spin" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M21 12a9 9 0 1 1-6.219-8.56"/></svg> Deleting…';

        try {
          const csrfToken = getCsrfToken();
          const resp = await fetch(formToSubmit.action, {
            method: "POST",
            headers: csrfToken ? { "X-CSRFToken": csrfToken } : {},
            body: new FormData(formToSubmit)
          });
          if (!resp.ok) {
            throw new Error("Delete failed (HTTP " + resp.status + ")");
          }
          const htmlText = await resp.text();
          syncFromHtmlResponse(htmlText);
          closeDeleteModal();
          showToast('Deleted "' + deletedName + '".', "success");
        } catch (err) {
          showToast(err.message || "Could not delete file.", "error");
        } finally {
          confirmBtn.disabled = false;
          confirmBtn.innerHTML = origHtml;
        }
      });
    }
  }

  function bindNavigationAndFilters() {
    document.querySelectorAll(".js-nav-view").forEach((btn) => {
      btn.addEventListener("click", () => {
        setView(btn.getAttribute("data-view") || "dashboard");
      });
    });

    document.querySelectorAll(".js-dept-filter").forEach((btn) => {
      btn.addEventListener("click", () => {
        const dept = btn.getAttribute("data-dept") || "ALL";
        const deptSelect = document.getElementById("filterDept");
        if (deptSelect) deptSelect.value = dept;
        if (activeView === "upload" || activeView === "settings") {
          setView("files");
        } else {
          closeMobileSidebar();
        }
        applyFiltersAndSort();
      });
    });

    const menuToggle = document.getElementById("menuToggle");
    const sidebarClose = document.getElementById("sidebarClose");
    const backdrop = document.getElementById("sidebarBackdrop");
    if (menuToggle) menuToggle.addEventListener("click", openMobileSidebar);
    if (sidebarClose) sidebarClose.addEventListener("click", closeMobileSidebar);
    if (backdrop) backdrop.addEventListener("click", closeMobileSidebar);

    const themeBtn = document.getElementById("themeToggleBtn");
    if (themeBtn) {
      themeBtn.addEventListener("click", () => {
        prefs.theme = prefs.theme === "dark" ? "light" : "dark";
        savePrefs(prefs);
        applyTheme(prefs.theme);
      });
    }

    const searchInput = document.getElementById("searchInput");
    const filterDept = document.getElementById("filterDept");
    const filterSem = document.getElementById("filterSem");
    const sortSelect = document.getElementById("sortSelect");
    const btnResetClient = document.getElementById("emptyResetBtn");
    const btnGoUpload = document.getElementById("emptyUploadBtn");

    if (searchInput) searchInput.addEventListener("input", applyFiltersAndSort);
    if (filterDept) filterDept.addEventListener("change", applyFiltersAndSort);
    if (filterSem) filterSem.addEventListener("change", applyFiltersAndSort);
    if (sortSelect) {
      sortSelect.value = prefs.defaultSort;
      sortSelect.addEventListener("change", applyFiltersAndSort);
    }

    if (btnResetClient) {
      btnResetClient.addEventListener("click", () => {
        if (window.location.search) {
          window.location.href = "/";
          return;
        }
        if (searchInput) searchInput.value = "";
        if (filterDept) filterDept.value = "ALL";
        if (filterSem) filterSem.value = "ALL";
        applyFiltersAndSort();
      });
    }

    if (btnGoUpload) {
      btnGoUpload.addEventListener("click", () => {
        setView("upload");
        const dropzone = document.getElementById("dropzone");
        if (dropzone) dropzone.focus();
      });
    }

    const btnTable = document.getElementById("btnViewTable");
    const btnGrid = document.getElementById("btnViewGrid");
    if (btnTable) btnTable.addEventListener("click", () => applyLayoutMode("table"));
    if (btnGrid) btnGrid.addEventListener("click", () => applyLayoutMode("grid"));

    // Settings controls
    const settingTheme = document.getElementById("settingTheme");
    const settingViewMode = document.getElementById("settingViewMode");
    const settingDefaultSort = document.getElementById("settingDefaultSort");
    const resetPrefsBtn = document.getElementById("resetPrefsBtn");

    if (settingTheme) {
      settingTheme.value = prefs.theme;
      settingTheme.addEventListener("change", () => {
        prefs.theme = settingTheme.value;
        savePrefs(prefs);
        applyTheme(prefs.theme);
      });
    }

    if (settingViewMode) {
      settingViewMode.value = prefs.viewMode;
      settingViewMode.addEventListener("change", () => {
        applyLayoutMode(settingViewMode.value);
      });
    }

    if (settingDefaultSort) {
      settingDefaultSort.value = prefs.defaultSort;
      settingDefaultSort.addEventListener("change", () => {
        prefs.defaultSort = settingDefaultSort.value;
        savePrefs(prefs);
        if (sortSelect) sortSelect.value = prefs.defaultSort;
        applyFiltersAndSort();
      });
    }

    if (resetPrefsBtn) {
      resetPrefsBtn.addEventListener("click", () => {
        prefs = Object.assign({}, defaultPrefs);
        savePrefs(prefs);
        applyTheme(prefs.theme);
        applyLayoutMode(prefs.viewMode);
        if (sortSelect) sortSelect.value = prefs.defaultSort;
        if (settingDefaultSort) settingDefaultSort.value = prefs.defaultSort;
        applyFiltersAndSort();
        showToast("Workspace preferences reset to defaults.", "success");
      });
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    applyTheme(prefs.theme);
    computeDashboardAndSidebarStats();
    applyLayoutMode(prefs.viewMode);
    bindNavigationAndFilters();
    bindUploadSection();
    bindRowDeleteButtons();
    bindDeleteModal();
    applyFiltersAndSort();
    setView("dashboard");
  });
})();
