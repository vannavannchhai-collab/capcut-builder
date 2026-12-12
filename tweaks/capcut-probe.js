/*
 * capcut-probe.js — Frida discovery + live unlock for CapCut
 *
 * CapCut is obfuscated, so instead of guessing class names we ask the runtime.
 * Run this on a (jailbroken / TrollStore + Frida) device with CapCut open:
 *
 *   frida -U -f com.lemon.lvoverseas -l capcut-probe.js --no-pause
 *
 * Modes (edit CONFIG below):
 *   mode: "scan"    -> only report candidate classes/methods (safe, read-only)
 *   mode: "trace"   -> scan + log every call to candidates as you tap around
 *   mode: "unlock"  -> scan + force YES on every BOOL candidate (live patch)
 *
 * Whatever it prints under "SUGGESTED PATTERNS" is what you paste into
 * Tweak.x -> DefaultPatterns() and rebuild, so you get a permanent dylib.
 */

var CONFIG = {
    mode: "trace",              // "scan" | "trace" | "unlock"
    verbose: false,             // log every class we walk (very noisy)
    // substrings, matched case-insensitively against selector names
    patterns: [
        "isvip", "vip", "ispro", "premium", "ispaid", "haspurchased",
        "purchased", "subscription", "subscribed", "paywall", "isunlocked",
        "isunlock", "watermark", "trial", "member", "entitlement", "receipt"
    ],
    // never touch these even if they match
    deny: [
        "isnetwork", "isloggedin", "isforeground", "isbackground",
        "isvalid", "isempty", "isnull", "isdark", "available", "isenabled"
    ],
    maxReport: 400
};

function lc(s) { return (s || "").toLowerCase(); }

function matchesAny(name, list) {
    var n = lc(name);
    for (var i = 0; i < list.length; i++) if (n.indexOf(list[i]) >= 0) return true;
    return false;
}

function isDenied(name) { return matchesAny(name, CONFIG.deny); }

function typeIsBool(t) {
    if (!t) return false;
    return t[0] === "c" || t[0] === "B";
}

function enumerateClasses() {
    var out = [];
    var n = ObjC.classes;
    for (var name in n) out.push(name);
    return out;
}

function scan() {
    var candidates = [];     // {cls, sel, bool, enc}
    var classes = enumerateClasses();

    for (var i = 0; i < classes.length; i++) {
        var cname = classes[i];
        var cls;
        try { cls = ObjC.classes[cname]; } catch (e) { continue; }
        if (!cls) continue;

        // class-level + instance-level methods
        ["classMethods", "instanceMethods"].forEach(function (kind) {
            var bucket = cls[kind];
            if (!bucket) return;
            var handles;
            try { handles = bucket; } catch (e) { return; }
            var names = [];
            // Object.keys works on the Frida method map
            try { names = Object.keys(handles); } catch (e) { return; }
            for (var k = 0; k < names.length; k++) {
                var sel = names[k];
                if (!matchesAny(sel, CONFIG.patterns) || isDenied(sel)) continue;
                var m = handles[sel];
                var enc = null;
                try { enc = m.returnType; } catch (e) {}
                var isBool = typeIsBool(enc ? enc.type : null);
                candidates.push({
                    cls: cname,
                    sel: sel,
                    kind: kind === "classMethods" ? "+" : "-",
                    bool: isBool,
                    enc: enc ? enc.type : "?"
                });
                if (CONFIG.verbose) console.log("[cand] " + cname + " " + sel);
            }
        });
    }
    return candidates;
}

function report(candidates) {
    console.log("\n===== CANDIDATES (" + candidates.length + ") =====");
    var shown = candidates.slice(0, CONFIG.maxReport);
    shown.forEach(function (c) {
        console.log(
            (c.kind === "+" ? "+" : "-") + "[" + c.cls + " " + c.sel + "]" +
            "  ret=" + c.enc + (c.bool ? "  <BOOL>" : "")
        );
    });
    if (candidates.length > shown.length)
        console.log("... " + (candidates.length - shown.length) + " more (raise maxReport)");

    // classes that look like a paywall / entitlement service
    var byClass = {};
    candidates.forEach(function (c) {
        byClass[c.cls] = byClass[c.cls] || [];
        byClass[c.cls].push(c.sel);
    });
    console.log("\n===== CLASSES BY HIT COUNT =====");
    Object.keys(byClass)
        .sort(function (a, b) { return byClass[b].length - byClass[a].length; })
        .slice(0, 25)
        .forEach(function (k) {
            console.log(byClass[k].length + "  " + k + "   e.g. " + byClass[k].slice(0, 3).join(", "));
        });

    // which tokens actually appear (these are the good patterns for Tweak.x)
    var tokens = {};
    candidates.forEach(function (c) {
        var s = lc(c.sel);
        CONFIG.patterns.forEach(function (p) {
            if (s.indexOf(p) >= 0) tokens[p] = (tokens[p] || 0) + 1;
        });
    });
    console.log("\n===== SUGGESTED PATTERNS (paste into Tweak.x) =====");
    var line = Object.keys(tokens)
        .sort(function (a, b) { return tokens[b] - tokens[a]; })
        .map(function (t) { return '"' + t + '",'; });
    console.log("    return @[" + line.join(" ") + "];");
    console.log("");
}

function hookCandidates(candidates, traceOnly) {
    var hooked = 0;

    candidates.forEach(function (c) {
        if (!c.bool) return;

        var method;
        try {
            var cls = ObjC.classes[c.cls];
            if (!cls) return;
            method = (c.kind === "+") ? cls[c.sel] : cls[c.sel];
            if (!method || method.implementation.isNull()) return;
        } catch (e) {
            if (CONFIG.verbose) console.log("[miss] " + c.cls + " " + c.sel + ": " + e);
            return;
        }

        try {
            Interceptor.attach(method.implementation, {
                onEnter: function (args) {
                    this.recv = ObjC.Object(args[0]);
                    console.log("[call] " + (c.kind === "+" ? "+" : "-") +
                                "[" + c.cls + " " + c.sel + "] on " +
                                (this.recv && this.recv.$className ? this.recv.$className : "?"));
                },
                onLeave: function (retval) {
                    if (traceOnly) return;
                    retval.replace(ptr(1));   // force BOOL YES
                }
            });
            hooked++;
        } catch (e) {
            if (CONFIG.verbose) console.log("[miss] " + c.cls + " " + c.sel + ": " + e);
        }
    });

    console.log("\n[hooked] " + hooked + " method(s)" +
                (traceOnly ? " (trace only, returning original)" : " -> forced YES"));
}

function traceStoreKit() {
    var SK = ["SKPaymentQueue", "SKProductsRequest", "SKReceiptRefreshRequest",
              "SKPaymentTransaction", "SKMutablePayment"];
    SK.forEach(function (cn) {
        var cls = ObjC.classes[cn];
        if (!cls) return;
        var names = Object.keys(cls.instanceMethods);
        names.forEach(function (sel) {
            try {
                var m = cls.instanceMethods[sel];
                Interceptor.attach(m.implementation, {
                    onEnter: function (args) {
                        console.log("[storekit] -[" + cn + " " + sel + "]");
                    }
                });
            } catch (e) {}
        });
    });
    console.log("[storekit] tracing payment/receipt classes");
}

// NSUserDefaults reads for entitlement-ish keys — most apps cache VIP here
function traceDefaults() {
    var cls = ObjC.classes.NSUserDefaults;
    if (!cls) return;
    ["objectForKey:", "boolForKey:", "integerForKey:", "stringForKey:"].forEach(function (sel) {
        try {
            var m = cls.instanceMethods[sel];
            Interceptor.attach(m.implementation, {
                onEnter: function (args) {
                    var key = new ObjC.Object(args[2]).toString();
                    if (matchesAny(key, ["vip", "pro", "premium", "subscri", "purchase",
                                         "paid", "unlock", "trial", "member", "entitlement"]))
                        console.log("[defaults] " + sel + " " + key);
                }
            });
        } catch (e) {}
    });
}

function main() {
    console.log("capcut-probe: mode=" + CONFIG.mode +
                " pid=" + Process.id + " (" + Process.arch + ")");
    var mod = Process.findModuleByName("CapCut");
    if (mod) console.log("main module: " + mod.name + " @" + mod.base +
                         " size=" + mod.size);

    var candidates = scan();
    report(candidates);

    traceDefaults();
    traceStoreKit();

    if (CONFIG.mode === "trace" || CONFIG.mode === "unlock")
        hookCandidates(candidates, CONFIG.mode !== "unlock");

    console.log("[ready] tap through the paywall / start a project and watch the log");
}

// let the app finish launching first
setTimeout(main, 1500);
