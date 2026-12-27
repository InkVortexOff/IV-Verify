(() => {
    "use strict";

    const proof = window.IVVProof;
    const root = document.documentElement;
    const panel = document.querySelector("[data-panel]");
    const state = root.dataset.state || "missing";
    const token = root.dataset.token || "";
    const challenge = root.dataset.challenge || "";
    const difficulty = Number(root.dataset.difficulty || "0");
    const expiresAt = Number(root.dataset.expires || "0");
    const browserBound = root.dataset.bindBrowser === "on";

    const puzzleData = {
        width: Number(root.dataset.puzzleWidth || "0"),
        height: Number(root.dataset.puzzleHeight || "0"),
        pieceWidth: Number(root.dataset.pieceWidth || "0"),
        pieceHeight: Number(root.dataset.pieceHeight || "0"),
        pieceY: Number(root.dataset.pieceY || "0"),
        maxX: Number(root.dataset.puzzleMax || "0")
    };

    const bind = (name) => document.querySelector(`[data-bind="${name}"]`);
    const screens = new Map();
    document.querySelectorAll("[data-screen]").forEach((element) => {
        screens.set(element.dataset.screen, element);
    });

    const statusEl = bind("status");
    const logEl = bind("log");
    const retry = bind("retry");
    const puzzleEl = bind("puzzle");
    const backgroundEl = bind("puzzle-bg");
    const pieceEl = bind("puzzle-piece");
    const slider = bind("slider");
    const fill = bind("slider-fill");
    const hint = bind("puzzle-hint");

    let submitting = false;
    let puzzleReady = false;
    let powPromise = null;
    let unlockPromise = null;
    let deviceInfo = null;
    let fingerprintPromise = null;
    let trail = [];
    let dragStartedAt = 0;
    let pointerActive = false;
    let trailLogged = false;

    const pad = (value) => String(value).padStart(2, "0");
    const frame = () => new Promise((resolve) => setTimeout(resolve, 0));

    function clock() {
        const now = new Date();
        return `${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;
    }

    function showScreen(name) {
        screens.forEach((element, key) => {
            element.hidden = key !== name;
        });
        if (panel) {
            panel.dataset.screen = name;
        }
    }

    function setStatus(text, tone) {
        if (!statusEl) {
            return;
        }
        statusEl.textContent = text;
        statusEl.dataset.tone = tone;
    }

    function setLayer(name, value, stateName) {
        const layer = document.querySelector(`[data-layer="${name}"]`);
        if (!layer) {
            return;
        }
        layer.classList.remove("is-ready", "is-work", "is-error");
        if (stateName) {
            layer.classList.add(`is-${stateName}`);
        }
        const label = layer.querySelector("strong");
        if (label) {
            label.textContent = value;
        }
    }

    function setFacts() {
        const player = bind("player");
        const session = bind("session");
        const expires = bind("expires");
        if (player) {
            player.textContent = root.dataset.player || "—";
        }
        if (session) {
            session.textContent = root.dataset.session || "—";
        }
        if (expires && expiresAt > 0) {
            const date = new Date(expiresAt);
            expires.textContent = `${pad(date.getHours())}:${pad(date.getMinutes())}`;
        }
    }

    function logLine(text) {
        if (!logEl) {
            return;
        }
        const line = document.createElement("li");
        const time = document.createElement("span");
        time.className = "t";
        time.textContent = clock();
        const message = document.createElement("span");
        message.textContent = text;
        line.append(time, message);
        logEl.append(line);
        while (logEl.children.length > 4) {
            logEl.firstElementChild.remove();
        }
        Array.from(logEl.children).forEach((item) => item.classList.remove("is-active"));
        line.classList.add("is-active");
    }

    function updateCountdown() {
        const left = bind("left");
        if (!left || expiresAt <= 0) {
            return;
        }
        const remaining = expiresAt - Date.now();
        if (remaining <= 0) {
            left.textContent = "00:00";
            if (panel && panel.dataset.screen === "work") {
                showScreen("expired");
                setStatus("истекла", "error");
            }
            return;
        }
        const seconds = Math.floor(remaining / 1000);
        left.textContent = `${pad(Math.floor(seconds / 60))}:${pad(seconds % 60)}`;
    }

    function markDone() {
        setLayer("proof", "готово", "ready");
        setLayer("browser", browserBound ? "привязан" : "выкл", browserBound ? "ready" : "");
        setLayer("gesture", "принят", "ready");
        showScreen("done");
        if (panel) {
            panel.classList.add("is-verified");
        }
        if (slider) {
            slider.disabled = true;
        }
        setStatus("подтверждено", "ok");
        const donePlayer = bind("done-player");
        if (donePlayer) {
            donePlayer.textContent = root.dataset.player || "—";
        }
        const doneTime = bind("done-time");
        if (doneTime) {
            const now = new Date();
            doneTime.textContent = `${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;
        }
        document.title = "Доступ разрешён — IV · VERIFY";
    }

    function markError(kind) {
        if (kind === "rate" || kind === "attempts") {
            showScreen("rate");
            setStatus("лимит", "error");
            return;
        }
        if (kind === "expired") {
            showScreen("expired");
            setStatus("истекла", "error");
            return;
        }
        if (kind === "missing") {
            showScreen("missing");
            setStatus("не найдена", "error");
            return;
        }
        if (kind === "browser") {
            showScreen("locked");
            setStatus("занята", "error");
            return;
        }
        showScreen("failed");
        setStatus("отказ", "error");
        if (retry) {
            retry.focus();
        }
    }

    function currentX() {
        return pieceEl && pieceEl.dataset.x ? Number(pieceEl.dataset.x) : 0;
    }

    function setPieceX(value) {
        if (!pieceEl) {
            return;
        }
        const x = Math.max(0, Math.min(puzzleData.maxX, value));
        pieceEl.style.left = `${(x / puzzleData.width) * 100}%`;
        pieceEl.dataset.x = String(Math.round(x));
        if (fill) {
            fill.style.width = `${puzzleData.maxX > 0 ? (x / puzzleData.maxX) * 100 : 0}%`;
        }
        const pct = puzzleData.maxX > 0 ? Math.round((x / puzzleData.maxX) * 100) : 0;
        const valueEl = bind("slider-value");
        if (valueEl) {
            valueEl.textContent = `${pct}%`;
        }
        if (slider) {
            slider.setAttribute("aria-valuetext", `${pct}%`);
        }
    }

    function updateFromSlider() {
        if (!slider) {
            return;
        }
        const value = Number(slider.value || 0);
        setPieceX((value / 1000) * puzzleData.maxX);
    }

    function recordGesture(x) {
        if (dragStartedAt === 0) {
            dragStartedAt = performance.now();
        }
        const time = Math.max(0, Math.round(performance.now() - dragStartedAt));
        const point = { t: time, x: Math.round(x) };
        if (trail.length >= 110) {
            trail[trail.length - 1] = point;
        } else {
            trail.push(point);
        }
        if (trail.length >= 2) {
            setLayer("gesture", "записан", "work");
            if (!trailLogged) {
                trailLogged = true;
                logLine("жест записан");
            }
        }
    }

    function gesturePayload() {
        return trail.map((point) => `${point.t}:${point.x}`).join(",");
    }

    function finishTrail(x) {
        const value = Math.round(x);
        if (trail.length === 0) {
            recordGesture(value);
            return;
        }
        const last = trail[trail.length - 1];
        if (last.x === value) {
            return;
        }
        const time = Math.max(last.t, Math.round(performance.now() - dragStartedAt));
        if (trail.length >= 110) {
            trail[trail.length - 1] = { t: time, x: value };
        } else {
            trail.push({ t: time, x: value });
        }
    }

    function snapTo(value) {
        const x = Math.max(0, Math.min(puzzleData.maxX, value));
        if (puzzleEl) {
            puzzleEl.classList.remove("is-error", "is-active");
            puzzleEl.classList.add("is-snapped");
        }
        if (pieceEl) {
            pieceEl.style.left = `${(x / puzzleData.width) * 100}%`;
            pieceEl.dataset.x = String(x);
        }
        if (slider && puzzleData.maxX > 0) {
            slider.value = String(Math.round((x / puzzleData.maxX) * 1000));
        }
        if (fill) {
            fill.style.width = `${puzzleData.maxX > 0 ? (x / puzzleData.maxX) * 100 : 0}%`;
        }
        const pct = puzzleData.maxX > 0 ? Math.round((x / puzzleData.maxX) * 100) : 0;
        const valueEl = bind("slider-value");
        if (valueEl) {
            valueEl.textContent = `${pct}%`;
        }
        if (slider) {
            slider.setAttribute("aria-valuetext", `${pct}%`);
        }
        if (hint) {
            hint.textContent = "Фрагмент на месте";
        }
    }

    function loadImage(element, source) {
        return new Promise((resolve, reject) => {
            if (!element) {
                reject(new Error("image"));
                return;
            }
            element.onload = () => resolve();
            element.onerror = () => reject(new Error("image"));
            element.src = source;
        });
    }

    async function preparePuzzle() {
        if (!token || puzzleData.width <= 0 || puzzleData.height <= 0
                || puzzleData.pieceWidth <= 0 || puzzleData.pieceHeight <= 0
                || !backgroundEl || !pieceEl) {
            throw new Error("puzzle");
        }
        if (puzzleData.maxX <= 0) {
            puzzleData.maxX = puzzleData.width - puzzleData.pieceWidth;
        }
        pieceEl.style.width = `${(puzzleData.pieceWidth / puzzleData.width) * 100}%`;
        pieceEl.style.height = `${(puzzleData.pieceHeight / puzzleData.height) * 100}%`;
        pieceEl.style.top = `${(puzzleData.pieceY / puzzleData.height) * 100}%`;
        setPieceX(0);
        await Promise.all([
            loadImage(backgroundEl, `/puzzle/bg/${encodeURIComponent(token)}`),
            loadImage(pieceEl, `/puzzle/piece/${encodeURIComponent(token)}`)
        ]);
        puzzleReady = true;
        if (puzzleEl) {
            puzzleEl.classList.add("is-ready");
        }
        if (slider) {
            slider.disabled = false;
            try {
                slider.focus({ preventScroll: true });
            } catch (error) {
                slider.focus();
            }
        }
        if (hint) {
            hint.textContent = "Потяните ползунок и совместите фрагмент с прорезью";
        }
        logLine("фрагмент готов");
        if (!submitting && panel && panel.dataset.screen === "work") {
            setStatus("сборка", "work");
        }
    }

    function startPow() {
        if (powPromise) {
            return powPromise;
        }
        if (!proof || !challenge || difficulty < 1) {
            return Promise.reject(new Error("pow"));
        }
        setLayer("proof", "считаем", "work");
        logLine("поиск nonce");
        powPromise = (async () => {
            const hasher = proof.createCounterHasher(`${challenge}:`);
            let counter = 0;
            const started = performance.now();
            for (;;) {
                const hash = hasher(counter);
                if (counter > 0 && (counter & 2047) === 0) {
                    await frame();
                    if (expiresAt > 0 && Date.now() >= expiresAt) {
                        throw new Error("expired");
                    }
                }
                if (proof.leadingZeroBits(hash) >= difficulty) {
                    break;
                }
                counter += 1;
                if (counter > 400000000) {
                    throw new Error("pow");
                }
            }
            const elapsed = performance.now() - started;
            setLayer("proof", "готово", "ready");
            logLine(`nonce ${counter} · ${(elapsed / 1000).toFixed(2)} с`);
            return counter;
        })();
        return powPromise;
    }

    function startFingerprint() {
        if (!fingerprintPromise) {
            fingerprintPromise = fingerprint()
                .catch(() => ({ hash: "fallback", signals: { wd: 0 } }));
        }
        return fingerprintPromise;
    }

    async function fingerprint() {
        const parts = [
            navigator.userAgent,
            navigator.language,
            navigator.languages ? navigator.languages.join(",") : "",
            `${screen.width}x${screen.height}`,
            String(screen.colorDepth),
            String(new Date().getTimezoneOffset()),
            String(navigator.hardwareConcurrency || 0),
            String(navigator.deviceMemory || 0),
            navigator.platform || ""
        ];
        try {
            const canvas = document.createElement("canvas");
            canvas.width = 240;
            canvas.height = 64;
            const context = canvas.getContext("2d");
            if (context) {
                context.textBaseline = "top";
                context.font = '16px "Times New Roman", serif';
                context.fillStyle = "#ff5a36";
                context.fillText("IV·VERIFY / 水 / \u0000", 2, 2);
                context.fillStyle = "rgba(10,11,14,.6)";
                context.fillRect(12, 20, 90, 22);
                parts.push(canvas.toDataURL());
            }
        } catch (error) {
            parts.push("no-canvas");
        }
        try {
            const context = document.createElement("canvas").getContext("webgl");
            if (context) {
                const extension = context.getExtension("WEBGL_debug_renderer_info");
                parts.push(String(extension
                    ? context.getParameter(extension.UNMASKED_RENDERER_WEBGL)
                    : context.getParameter(context.RENDERER)));
            }
        } catch (error) {
            parts.push("no-webgl");
        }
        const signals = {
            wd: navigator.webdriver ? 1 : 0,
            hc: navigator.hardwareConcurrency || 0,
            lang: navigator.languages ? navigator.languages.length : 0,
            touch: navigator.maxTouchPoints || 0,
            dpr: Math.round((window.devicePixelRatio || 1) * 100)
        };
        return {
            hash: proof.hex(proof.sha256(new TextEncoder().encode(parts.join("|")))),
            signals
        };
    }

    function unlockGate() {
        if (unlockPromise) {
            return unlockPromise;
        }
        unlockPromise = (async () => {
            const [counter, device] = await Promise.all([startPow(), startFingerprint()]);
            const response = await fetch("/api/unlock", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    token,
                    counter,
                    fp: device.hash,
                    wd: device.signals && device.signals.wd ? 1 : 0
                })
            });
            const result = await response.json().catch(() => ({ ok: false, error: "network" }));
            if (!result || !result.ok) {
                unlockPromise = null;
                throw new Error(result && result.error ? result.error : "unlock");
            }
            setLayer("browser", browserBound ? "привязан" : "выкл", browserBound ? "ready" : "");
            logLine("доступ к пазлу открыт");
            return device;
        })();
        return unlockPromise;
    }

    function openPuzzle() {
        unlockGate()
            .then((device) => {
                deviceInfo = device;
                return preparePuzzle();
            })
            .catch((error) => {
                const kind = error && error.message ? error.message : "failed";
                if (kind === "expired" || kind === "missing" || kind === "browser"
                        || kind === "rate" || kind === "attempts" || kind === "fingerprint") {
                    markError(kind);
                    return;
                }
                if (kind === "pow") {
                    setLayer("proof", "ошибка", "error");
                }
                logLine("пазл недоступен");
                markError("failed");
            });
    }

    function handleBehaviorError() {
        if (puzzleEl) {
            puzzleEl.classList.remove("is-active");
            puzzleEl.classList.add("is-error");
        }
        setLayer("gesture", "не распознан", "error");
        setStatus("жест", "error");
        if (hint) {
            hint.textContent = "Движение выглядит неестественно. Потяните ползунок плавно, как обычно.";
        }
        logLine("поведение не распознано");
        if (slider) {
            slider.disabled = false;
        }
        trail = [];
        dragStartedAt = 0;
        pointerActive = false;
        submitting = false;
    }

    function handleGestureError() {
        if (puzzleEl) {
            puzzleEl.classList.remove("is-active");
            puzzleEl.classList.add("is-error");
        }
        setLayer("gesture", "не распознан", "error");
        setStatus("жест", "error");
        if (hint) {
            hint.textContent = "Жест не распознан. Потяните ползунок ещё раз.";
        }
        logLine("жест не распознан");
        if (slider) {
            slider.disabled = false;
        }
        trail = [];
        dragStartedAt = 0;
        pointerActive = false;
        submitting = false;
    }

    function handlePuzzleError() {
        if (puzzleEl) {
            puzzleEl.classList.remove("is-active");
            puzzleEl.classList.add("is-error");
        }
        setStatus("не совпало", "error");
        if (hint) {
            hint.textContent = "Не совпало. Подвиньте фрагмент ещё раз.";
        }
        logLine("позиция не совпала");
        if (slider) {
            slider.disabled = false;
        }
        trail = [];
        dragStartedAt = 0;
        pointerActive = false;
        submitting = false;
    }

    async function submitPuzzle() {
        if (submitting || !puzzleReady) {
            return;
        }
        submitting = true;
        if (slider) {
            slider.disabled = true;
        }
        if (puzzleEl) {
            puzzleEl.classList.remove("is-error", "is-active");
        }
        setStatus("проверка", "work");
        if (hint) {
            hint.textContent = "Проверяем фрагмент…";
        }
        const x = currentX();
        finishTrail(x);
        const gesture = gesturePayload();
        logLine("ползунок отпущен");
        try {
            if (!deviceInfo) {
                deviceInfo = await unlockGate();
            }
            const counter = await startPow();
            const response = await fetch("/api/verify", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ token, counter, fp: deviceInfo.hash, x, gesture })
            });
            const result = await response.json().catch(() => ({ ok: false, error: "network" }));
            if (result && result.ok) {
                if (Number.isFinite(result.x) && puzzleData.maxX > 0) {
                    snapTo(result.x);
                }
                setLayer("gesture", "принят", "ready");
                setStatus("подтверждено", "ok");
                logLine("фрагмент на месте");
                setTimeout(markDone, 700);
                return;
            }
            if (result && result.error === "gesture") {
                handleGestureError();
                return;
            }
            if (result && result.error === "puzzle") {
                handlePuzzleError();
                return;
            }
            if (result && result.error === "behavior") {
                handleBehaviorError();
                return;
            }
            if (result && (result.error === "unlock" || result.error === "fingerprint")) {
                markError("browser");
                return;
            }
            markError(result && result.error ? result.error : "failed");
        } catch (error) {
            powPromise = null;
            if (error && (error.message === "expired" || error.message === "pow")) {
                setLayer("proof", "ошибка", "error");
            }
            if (error && error.message === "expired") {
                markError("expired");
            } else {
                markError("failed");
            }
        } finally {
            submitting = false;
        }
    }

    function resetToWork() {
        showScreen("work");
        setStatus("вычисление", "work");
        submitting = false;
        powPromise = null;
        trail = [];
        dragStartedAt = 0;
        pointerActive = false;
        trailLogged = false;
        setLayer("proof", `${difficulty} бит`, "");
        setLayer("browser", browserBound ? "привязан" : "выкл", browserBound ? "ready" : "");
        setLayer("gesture", "ожидание", "");
        if (hint) {
            hint.textContent = "Потяните ползунок и совместите фрагмент с прорезью";
        }
        unlockPromise = null;
        if (!puzzleReady) {
            openPuzzle();
        } else if (slider) {
            slider.disabled = false;
        }
    }

    if (slider) {
        slider.addEventListener("pointerdown", () => {
            if (submitting) {
                return;
            }
            pointerActive = true;
            dragStartedAt = performance.now();
            trail = [];
            trailLogged = false;
            if (puzzleEl) {
                puzzleEl.classList.add("is-active");
            }
            setLayer("gesture", "запись", "work");
            recordGesture(currentX());
        });
        slider.addEventListener("input", () => {
            if (submitting) {
                return;
            }
            if (dragStartedAt === 0) {
                dragStartedAt = performance.now();
                trail = [];
                trailLogged = false;
            }
            updateFromSlider();
            recordGesture(currentX());
            if (puzzleEl) {
                puzzleEl.classList.remove("is-error");
                puzzleEl.classList.add("is-active");
            }
            setStatus("сборка", "work");
        });
        slider.addEventListener("change", submitPuzzle);
        slider.addEventListener("pointerup", () => {
            if (pointerActive) {
                recordGesture(currentX());
                pointerActive = false;
            }
            if (puzzleEl) {
                puzzleEl.classList.remove("is-active");
            }
            submitPuzzle();
        });
        slider.addEventListener("keyup", (event) => {
            if (event.key === "Enter" || event.key === " ") {
                event.preventDefault();
                submitPuzzle();
            }
        });
    }

    if (retry) {
        retry.addEventListener("click", resetToWork);
    }

    document.querySelectorAll("[data-action='reload']").forEach((button) => {
        button.addEventListener("click", () => window.location.reload());
    });

    document.querySelectorAll("[data-action='copy']").forEach((button) => {
        button.addEventListener("click", async () => {
            const original = button.textContent;
            let copied = false;
            try {
                await navigator.clipboard.writeText(window.location.href);
                copied = true;
            } catch (error) {
                try {
                    const area = document.createElement("textarea");
                    area.value = window.location.href;
                    area.setAttribute("readonly", "");
                    area.style.position = "fixed";
                    area.style.opacity = "0";
                    document.body.append(area);
                    area.select();
                    copied = document.execCommand("copy");
                    area.remove();
                } catch (fallbackError) {
                    copied = false;
                }
            }
            button.textContent = copied ? "Скопировано" : "Не удалось";
            setTimeout(() => {
                button.textContent = original;
            }, 1600);
        });
    });

    setFacts();
    setLayer("proof", `${difficulty} бит`, "");
    setLayer("browser", browserBound ? "привязан" : "выкл", browserBound ? "ready" : "");
    setLayer("gesture", "ожидание", "");
    setInterval(updateCountdown, 1000);
    updateCountdown();

    if (state === "pending") {
        showScreen("work");
        setStatus("ожидание", "work");
        logLine("сессия открыта");
        if (browserBound) {
            logLine("браузер привязан");
        }
        openPuzzle();
    } else if (state === "done") {
        markDone();
    } else if (state === "expired") {
        showScreen("expired");
        setStatus("истекла", "error");
    } else if (state === "rate") {
        showScreen("rate");
        setStatus("лимит", "error");
    } else if (state === "locked") {
        showScreen("locked");
        setStatus("занята", "error");
        setLayer("browser", "занят", "error");
    } else {
        showScreen("missing");
        setStatus("не найдена", "error");
    }
})();
