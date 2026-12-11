"use strict";

document.addEventListener("DOMContentLoaded", () => {
    const scanForm = document.getElementById("scanForm");
    const urlInput = scanForm?.querySelector('input[name="url"]');

    if (!scanForm || !urlInput) {
        console.warn("AstroWeb: Scan form was not found.");
        return;
    }

    const submitButton = scanForm.querySelector(
        'button[type="submit"], input[type="submit"]'
    );

    const originalButtonText = submitButton
        ? (submitButton.textContent || submitButton.value).trim()
        : "";

    // Must match MAX_URL_LENGTH in url_detection.py.
    const MAX_URL_LENGTH = 2048;

    // After this many milliseconds, tell the user the scan is still running.
    const SLOW_SCAN_MS = 10000;

    let slowTimer = null;

    // A copy of the last results, so the Back button can bring them back.
    let savedResult = null;

    // #result is looked up each time because the page may swap it out.
    function getResultBox() {
        return document.getElementById("result");
    }

    function setButtonText(text) {
        if (!submitButton) return;

        if (submitButton.tagName === "INPUT") {
            submitButton.value = text;
        } else {
            submitButton.textContent = text;
        }
    }

    // Show a message inside #result using the same classes as the template
    // (result-error, result-scanning), so style.css colours it correctly.
    function showMessage(message, type = "info") {
        const resultBox = getResultBox();
        if (!resultBox) return;

        resultBox.textContent = message;
        resultBox.className = `result-${type}`;
        resultBox.setAttribute("role", type === "error" ? "alert" : "status");
        resultBox.hidden = false;
    }

    // Put the form back to its normal, ready state.
    function resetForm() {
        clearTimeout(slowTimer);
        slowTimer = null;

        scanForm.dataset.submitting = "false";
        scanForm.removeAttribute("aria-busy");

        if (submitButton) {
            submitButton.disabled = false;
            setButtonText(originalButtonText);
        }
    }

    function markInvalid(message) {
        urlInput.setAttribute("aria-invalid", "true");
        showMessage(message, "error");
        urlInput.focus();
    }

    // Example URL buttons.
    document.addEventListener("click", (event) => {
        const example = event.target.closest(
            "[data-example-url], [data-url], .example-chip"
        );

        if (!example) return;

        // Stop a chip inside the form from submitting it by accident.
        event.preventDefault();

        // Don't change the URL while a scan is already running.
        if (scanForm.dataset.submitting === "true") return;

        const exampleUrl =
            example.dataset.exampleUrl ||
            example.dataset.url ||
            example.dataset.example;

        if (!exampleUrl) return;

        urlInput.value = exampleUrl;
        urlInput.focus();

        urlInput.dispatchEvent(
            new Event("input", { bubbles: true })
        );
    });

    // Clear the error state as soon as the user starts typing again.
    urlInput.addEventListener("input", () => {
        urlInput.removeAttribute("aria-invalid");
    });

    // Handle scan submission.
    scanForm.addEventListener("submit", (event) => {
        // Prevent accidental duplicate submissions.
        if (scanForm.dataset.submitting === "true") {
            event.preventDefault();
            return;
        }

        const url = urlInput.value.trim();

        if (!url) {
            event.preventDefault();
            markInvalid("Please enter a website URL.");
            return;
        }

        if (url.length > MAX_URL_LENGTH) {
            event.preventDefault();
            markInvalid(`URL is too long (max ${MAX_URL_LENGTH} characters).`);
            return;
        }

        const tokenInput = scanForm.querySelector('input[name="csrf_token"]');

        if (!tokenInput || !tokenInput.value) {
            event.preventDefault();
            showMessage("Security token missing. Please reload the page.", "error");
            return;
        }

        // Send the trimmed URL, not the one with extra spaces.
        urlInput.value = url;

        scanForm.dataset.submitting = "true";
        scanForm.setAttribute("aria-busy", "true");

        if (submitButton) {
            submitButton.disabled = true;
            setButtonText("Scanning...");
        }

        // Keep the old results so the Back button can show them again.
        const resultBox = getResultBox();
        savedResult = resultBox ? resultBox.cloneNode(true) : null;

        showMessage("Scanning website. Please wait...", "scanning");

        slowTimer = setTimeout(() => {
            showMessage(
                "Still scanning. Slow websites can take up to 20 seconds...",
                "scanning"
            );
        }, SLOW_SCAN_MS);

        // Allow the normal Flask POST request to continue.
        // Flask will return the completed results page.
    });

    // Restore the page when the user comes back with the Back button.
    window.addEventListener("pageshow", (event) => {
        resetForm();

        // event.persisted is true when the browser restored the page from
        // its back/forward cache, still showing "Scanning...".
        if (event.persisted && savedResult) {
            getResultBox()?.replaceWith(savedResult);
            savedResult = null;
        }
    });

    console.log("AstroWeb JavaScript initialized successfully.");
});