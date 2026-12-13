/**
 * static/js/ui_motion.js
 * ============================================================
 * Framer Motion (motion@11) + Web Animations API Fallback
 * Handles:
 *   - Smooth page entrance & exit transitions
 *   - Staggered card / list reveal animations
 *   - Interactive hover / press micro-interactions
 *   - Glassmorphic SaaS toast notifications
 *   - Button loading spinner states
 */

(function (global) {
    'use strict';

    let motionLib = null;

    async function loadFramerMotion() {
        if (motionLib) return motionLib;
        try {
            motionLib = await import('https://cdn.jsdelivr.net/npm/motion@11.15.0/+esm');
        } catch (_) {
            motionLib = null;
        }
        return motionLib;
    }

    function fallbackAnimate(el, keyframes, opts = {}) {
        if (!el || !el.animate) return;
        const duration = (opts.duration || 0.45) * 1000;
        const delay = (opts.delay || 0) * 1000;
        const keys = [];
        const len = Math.max(
            ...(Object.values(keyframes).map((v) => (Array.isArray(v) ? v.length : 1)))
        );
        for (let i = 0; i < len; i++) {
            const frame = {};
            const transforms = [];
            for (const [prop, val] of Object.entries(keyframes)) {
                const v = Array.isArray(val) ? val[Math.min(i, val.length - 1)] : val;
                if (prop === 'y') transforms.push(`translateY(${typeof v === 'number' ? v + 'px' : v})`);
                else if (prop === 'x') transforms.push(`translateX(${typeof v === 'number' ? v + 'px' : v})`);
                else if (prop === 'scale') transforms.push(`scale(${v})`);
                else frame[prop] = v;
            }
            if (transforms.length) frame.transform = transforms.join(' ');
            keys.push(frame);
        }
        try {
            el.animate(keys, {
                duration,
                delay,
                easing: 'cubic-bezier(0.22, 1, 0.36, 1)',
                fill: 'both',
            });
        } catch (_) {}
    }

    async function animateEl(el, keyframes, opts = {}) {
        const lib = await loadFramerMotion();
        if (lib && lib.animate) {
            try {
                return lib.animate(el, keyframes, {
                    duration: opts.duration || 0.5,
                    delay: opts.delay || 0,
                    easing: opts.easing || [0.22, 1, 0.36, 1],
                });
            } catch (_) {}
        }
        return fallbackAnimate(el, keyframes, opts);
    }

    // ── Toast Notifications ───────────────────────────────────────────────────
    const TOAST_ICONS = {
        success: '✓',
        danger: '✕',
        error: '✕',
        warning: '!',
        info: 'i',
    };

    const TOAST_TITLES = {
        success: 'Verified',
        danger: 'Security Alert',
        error: 'Error',
        warning: 'Attention',
        info: 'Notice',
    };

    function getToastContainer() {
        let container = document.getElementById('saasToastStack');
        if (!container) {
            container = document.createElement('div');
            container.id = 'saasToastStack';
            container.className = 'toast-stack';
            document.body.appendChild(container);
        }
        return container;
    }

    async function showToast(message, type = 'info', title = null, durationMs = 4800) {
        const normType = type === 'error' ? 'danger' : type;
        const stack = getToastContainer();

        const toast = document.createElement('div');
        toast.className = `saas-toast saas-toast-${normType}`;
        toast.setAttribute('role', 'alert');

        const iconSpan = document.createElement('div');
        iconSpan.className = 'saas-toast-icon';
        iconSpan.textContent = TOAST_ICONS[normType] || 'i';

        const body = document.createElement('div');
        body.className = 'saas-toast-body';

        const heading = document.createElement('div');
        heading.className = 'saas-toast-title';
        heading.textContent = title || TOAST_TITLES[normType] || 'Notification';

        const msg = document.createElement('div');
        msg.className = 'saas-toast-msg';
        msg.textContent = message;

        body.appendChild(heading);
        body.appendChild(msg);

        const closeBtn = document.createElement('button');
        closeBtn.type = 'button';
        closeBtn.className = 'saas-toast-close';
        closeBtn.innerHTML = '&times;';
        closeBtn.setAttribute('aria-label', 'Close');

        const progress = document.createElement('div');
        progress.className = 'saas-toast-progress';
        progress.style.animationDuration = `${durationMs}ms`;

        toast.appendChild(iconSpan);
        toast.appendChild(body);
        toast.appendChild(closeBtn);
        toast.appendChild(progress);
        stack.appendChild(toast);

        animateEl(toast, { opacity: [0, 1], x: [36, 0], scale: [0.95, 1] }, { duration: 0.35 });

        let removed = false;
        const dismiss = async () => {
            if (removed) return;
            removed = true;
            await animateEl(toast, { opacity: [1, 0], x: [0, 40], scale: [1, 0.94] }, { duration: 0.22 });
            setTimeout(() => toast.remove(), 220);
        };

        closeBtn.addEventListener('click', dismiss);
        if (durationMs > 0) {
            setTimeout(dismiss, durationMs);
        }
    }

    // ── Button Loading Helper ─────────────────────────────────────────────────
    function setButtonLoading(btn, isLoading, loadingText = 'Processing...') {
        if (!btn) return;
        if (isLoading) {
            if (!btn.dataset.originalHtml) {
                btn.dataset.originalHtml = btn.innerHTML;
            }
            btn.disabled = true;
            btn.classList.add('is-loading');
            btn.innerHTML = `<span class="btn-spinner" aria-hidden="true"></span><span>${loadingText}</span>`;
        } else {
            btn.disabled = false;
            btn.classList.remove('is-loading');
            if (btn.dataset.originalHtml) {
                btn.innerHTML = btn.dataset.originalHtml;
            }
        }
    }

    // ── Page & Component Animations ───────────────────────────────────────────
    async function initMotion() {
        const lib = await loadFramerMotion();

        const pageEl = document.querySelector('[data-motion-page]');
        if (pageEl) {
            animateEl(pageEl, { opacity: [0, 1], y: [18, 0] }, { duration: 0.48 });
        }

        const staggerItems = Array.from(document.querySelectorAll('[data-motion-stagger]'));
        if (staggerItems.length) {
            if (lib && lib.animate && lib.stagger) {
                try {
                    lib.animate(
                        staggerItems,
                        { opacity: [0, 1], y: [22, 0], scale: [0.98, 1] },
                        { duration: 0.45, delay: lib.stagger(0.065), easing: [0.22, 1, 0.36, 1] }
                    );
                } catch (_) {
                    staggerItems.forEach((el, idx) =>
                        fallbackAnimate(el, { opacity: [0, 1], y: [20, 0] }, { duration: 0.42, delay: idx * 0.06 })
                    );
                }
            } else {
                staggerItems.forEach((el, idx) =>
                    fallbackAnimate(el, { opacity: [0, 1], y: [20, 0] }, { duration: 0.42, delay: idx * 0.06 })
                );
            }
        }

        // Convert server-flashed messages into sleek toasts as well
        document.querySelectorAll('[data-flash-toast]').forEach((node) => {
            const cat = node.getAttribute('data-category') || 'info';
            const text = node.textContent.trim();
            if (text) showToast(text, cat);
        });

        // Smooth page exit transitions for internal navigation links
        document.querySelectorAll('a[href]').forEach((link) => {
            const href = link.getAttribute('href') || '';
            if (
                href.startsWith('/') &&
                !href.startsWith('//') &&
                !link.hasAttribute('download') &&
                !link.getAttribute('target') &&
                !link.getAttribute('onclick')
            ) {
                link.addEventListener('click', (e) => {
                    if (e.metaKey || e.ctrlKey || e.shiftKey || !pageEl) return;
                    e.preventDefault();
                    animateEl(pageEl, { opacity: [1, 0], y: [0, -10] }, { duration: 0.18 });
                    setTimeout(() => {
                        window.location.href = href;
                    }, 160);
                });
            }
        });
    }

    document.addEventListener('DOMContentLoaded', initMotion);

    global.SRPMotion = {
        animateEl,
        showToast,
        setButtonLoading,
    };
    global.showToast = showToast;
    global.setButtonLoading = setButtonLoading;
})(window);
