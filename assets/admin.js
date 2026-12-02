(function() {
    var wrap = document.querySelector(".uvsettings");
    if(!wrap)return;
    var links = wrap.querySelectorAll("[data-uv-settings-link]"), panes = wrap.querySelectorAll("[data-uv-settings-pane]"), tools = wrap.querySelectorAll("[data-uv-tools]");
    function activate(id) {
        links.forEach(function(b) {
            b.setAttribute("aria-selected", b.dataset.uvSettingsLink === id ? "true": "false")
        });
        panes.forEach(function(p) {
            p.hidden = p.dataset.uvSettingsPane !== id
        });
        tools.forEach(function(p) {
            p.hidden = p.dataset.uvTools !== id
        });
        var footer = wrap.querySelector("[data-uv-editable-only]");
        if(footer)footer.hidden = id !== "login" && id !== "alerts"
    }
    links.forEach(function(b) {
        b.addEventListener("click", function() {
            activate(b.dataset.uvSettingsLink)
        })
    });
    var form = wrap.querySelector("#uvsettings-form");
    if(form) {
        form.addEventListener("submit", function() {
            var active = wrap.querySelector("[data-uv-settings-link][aria-selected=true]");
            var id = active ? active.dataset.uvSettingsLink: "general";
            ["email_alerts_present", "email_alerts", "alert_email", "login_threshold", "login_window", "login_cooldown"].forEach(function(name) {
                var el = form.elements.namedItem(name);
                if(el)el.disabled = (id === "alerts" ? (name.indexOf("login_") === 0): (id === "login" ? (name.indexOf("login_") !== 0): true))
            })
        })
    }
    activate("general")
})();
(function() {
    var wrap = document.querySelector(".uviar-security-wrap");
    if(!wrap)return;
    var tabs = wrap.querySelectorAll("[data-uv-tab]");
    var panels = wrap.querySelectorAll("[data-uv-panel]");
    function activate(id) {
        tabs.forEach(function(b) {
            var active = b.getAttribute("data-uv-tab") === id;
            b.setAttribute("aria-selected", active ? "true": "false")
        });
        panels.forEach(function(p) {
            p.hidden = p.getAttribute("data-uv-panel") !== id
        })
    }
    tabs.forEach(function(b) {
        b.addEventListener("click", function() {
            activate(b.getAttribute("data-uv-tab"))
        })
    });
    var filter = wrap.querySelector("#uviar-filter");
    if(filter) {
        filter.addEventListener("change", function() {
            if(filter.form) {
                filter.form.submit()
            }
        })
    }
    var params = new URLSearchParams(window.location.search);
    if(params.has("uvmessages"))activate("messages");
    else if(params.has("uvlog_active") || params.has("uviar_filter"))activate("events");
    else if(params.has("uviar_notice")) {
        var n = params.get("uviar_notice");
        if(n === "scanned")activate("scans");
        else if(n === "saved" || n === "mail_sent" || n === "mail_failed" || n === "reset")activate("settings");
        else if(n === "cleared")activate("events")
    }
})();
(function() {
    var root = document.querySelector(".uvlog");
    if(!root)return;
    var events = (window.uviarSecurityLogData || []);
    var rows = Array.from(root.querySelectorAll("#uvlog-rows tr")), page = 0, perPage = 7, visible = [];
    var search = root.querySelector("#uvlog-search"), level = root.querySelector("#uvlog-level"), type = root.querySelector("#uvlog-type"), date = root.querySelector("#uvlog-date");
    function update() {
        var q = search.value.toLocaleLowerCase(), now = Date.now()/1000, days = Number(date.value);
        visible = rows.filter(function(r) {
            return(!level.value || r.dataset.uvLevel === level.value) && (!type.value || r.dataset.uvType === type.value) && (!days || Number(r.dataset.uvTime) >= now - days*86400) && r.textContent.toLocaleLowerCase().includes(q)
        });
        var max = Math.max(0, Math.ceil(visible.length/perPage) - 1);
        page = Math.min(page, max);
        rows.forEach(function(r) {
            r.hidden = true;
            r.style.display = "none"
        });
        visible.slice(page*perPage, (page + 1)*perPage).forEach(function(r) {
            r.hidden = false;
            r.style.display = "table-row"
        });
        root.querySelector("#uvlog-count").textContent = visible.length ? (uviarSecurityI18n.showing || "Showing %1$d–%2$d of %3$d").replace("%1$d", page*perPage + 1).replace("%2$d", Math.min((page + 1)*perPage, visible.length)).replace("%3$d", visible.length) : (uviarSecurityI18n.no_events || "0 events");
        root.querySelector("#uvlog-page").textContent = (page + 1) + " / " + Math.max(1, Math.ceil(visible.length/perPage));
        root.querySelector("#uvlog-empty").hidden = visible.length !== 0;
        root.querySelector("#uvlog-prev").disabled = page === 0;
        root.querySelector("#uvlog-next").disabled = page >= max;
    }
    root.querySelector("#uvlog-prev").addEventListener("click", function() {
        page--;
        update()
    });
    root.querySelector("#uvlog-next").addEventListener("click", function() {
        page++;
        update()
    });
    root.querySelector("#uvlog-export").addEventListener("click", function() {
        var cols = [[uviarSecurityI18n.csv_date_time || "Date & time", uviarSecurityI18n.csv_level || "Level", uviarSecurityI18n.csv_event || "Event", uviarSecurityI18n.csv_details || "Details"]].concat(visible.map(function(r) {
            var e = events[Number(r.dataset.uvIndex)];
            return[e.time, e.level, e.type, e.message]
        }));
        var csv = "\\uFEFF" + cols.map(function(c) {
            return c.map(function(v) {
                return "\\\"" + String(v).replace(/\\\"/g, "\\\"\\\"") + "\\\""
            }).join(";")
        }).join("\\r\\n");
        var blob = new Blob([csv], {
            type: "text/csv;charset=utf-8"
        }), url = URL.createObjectURL(blob), a = document.createElement("a");
        a.href = url;
        a.download = "uviar-security-logboek.csv";
        a.click();
        setTimeout(function() {
            URL.revokeObjectURL(url)
        }, 1000)
    });
    update();
})();
(function() {
    var wrap = document.querySelector(".uviar-security-wrap");
    if(!wrap)return;
    wrap.querySelectorAll("[data-uvo-open]").forEach(function(btn) {
        btn.addEventListener("click", function() {
            var target = btn.getAttribute("data-uvo-open"), tab = wrap.querySelector("[data-uv-tab=\"" + target + "\"]");
            if(tab) {
                tab.click();
                tab.scrollIntoView({
                    behavior: "smooth", block: "start"
                })
            }
        })
    })
})();
(function() {
    var input = document.getElementById("uvhelp-search");
    if(!input)return;
    input.addEventListener("input", function() {
        var term = input.value.toLocaleLowerCase().trim(), visible = 0;
        document.querySelectorAll(".uvhelp-group").forEach(function(group) {
            var count = 0;
            group.querySelectorAll(".uvhelp-entry").forEach(function(entry) {
                var match = entry.textContent.toLocaleLowerCase().indexOf(term) !==  - 1;
                entry.hidden = !match;
                if(match)count++
            });
            group.hidden = count === 0;
            visible += count
        });
        document.getElementById("uvhelp-empty").hidden = visible !== 0
    })
})();
