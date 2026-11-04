//! Static guards on the page compiled into the binary. The content security
//! policy blocks what these look for; the guards keep it from being written.
//! Each guard is shown to fail on a trapped sample before it is trusted.

const PAGE: &str = include_str!("../src/ui/config.html");

fn find_all(text: &str, needle: &str) -> Vec<usize> {
    let (t, n) = (text.to_ascii_lowercase(), needle.to_ascii_lowercase());
    t.match_indices(&n).map(|(i, _)| i).collect()
}

fn is_ident(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '$'
}

fn around(text: &str, at: usize) -> String {
    let from = text[..at].char_indices().rev().nth(12).map_or(0, |(i, _)| i);
    text[from..].chars().take(40).collect()
}

/// `http:`, `https:` and protocol-relative `//host` in a value position.
fn external_urls(text: &str) -> Vec<String> {
    let mut found: Vec<String> = ["http:", "https:"].iter().flat_map(|n| find_all(text, n)).map(|i| around(text, i)).collect();
    for i in find_all(text, "//") {
        let before = text[..i].trim_end_matches([' ', '\t', '\n', '\r']).chars().next_back();
        let after = text[i + 2..].chars().next();
        if matches!(before, Some('"' | '\'' | '`' | '(' | '=' | ',')) && after.is_some_and(|c| c.is_ascii_alphanumeric()) {
            found.push(around(text, i));
        }
    }
    found
}

fn css_urls(text: &str) -> Vec<String> {
    find_all(text, "url(").into_iter().map(|i| around(text, i)).collect()
}

fn calls(text: &str, name: &str) -> Vec<usize> {
    find_all(text, name)
        .into_iter()
        .filter(|&i| {
            let before = text[..i].chars().next_back();
            let after = text[i + name.len()..].trim_start().chars().next();
            !before.is_some_and(is_ident) && after == Some('(')
        })
        .collect()
}

fn script_sinks(text: &str) -> Vec<String> {
    let mut found: Vec<usize> = ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"]
        .iter()
        .flat_map(|n| find_all(text, n))
        .collect();
    found.extend(calls(text, "eval"));
    for i in find_all(text, "new") {
        let rest = text[i + 3..].trim_start();
        let spaced = text[i + 3..].starts_with(|c: char| c.is_whitespace());
        if spaced && rest.to_ascii_lowercase().starts_with("function") && !rest[8..].starts_with(is_ident) {
            found.push(i);
        }
    }
    found.into_iter().map(|i| around(text, i)).collect()
}

/// Open tags with their attribute text, outside `<script>` and `<style>` bodies.
fn tags(text: &str) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(rel) = text[at..].find('<') {
        let start = at + rel;
        if !text[start + 1..].starts_with(|c: char| c.is_ascii_alphabetic()) {
            at = start + 1;
            continue;
        }
        let mut quote = None;
        let mut end = text.len();
        for (i, c) in text[start..].char_indices() {
            match (quote, c) {
                (None, '>') => {
                    end = start + i;
                    break;
                }
                (None, '"' | '\'') => quote = Some(c),
                (Some(q), c) if c == q => quote = None,
                _ => {}
            }
        }
        let tag = &text[start + 1..end.min(text.len())];
        let name: String = tag.chars().take_while(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase();
        out.push(tag.to_string());
        at = end + 1;
        if name == "script" || name == "style" {
            let close = format!("</{name}");
            at = lower[at.min(lower.len())..].find(&close).map_or(text.len(), |i| at + i);
        }
        if at >= text.len() {
            break;
        }
    }
    out
}

fn attribute_names(tag: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut chars = tag.char_indices().peekable();
    while chars.next_if(|(_, c)| !c.is_whitespace()).is_some() {}
    while let Some(&(i, c)) = chars.peek() {
        if c.is_whitespace() || c == '/' {
            chars.next();
            continue;
        }
        let mut end = i;
        while let Some(&(j, d)) = chars.peek() {
            if d.is_whitespace() || d == '=' || d == '/' {
                break;
            }
            end = j + d.len_utf8();
            chars.next();
        }
        names.push(tag[i..end].to_ascii_lowercase());
        while chars.next_if(|(_, d)| d.is_whitespace()).is_some() {}
        if chars.next_if(|(_, d)| *d == '=').is_some() {
            while chars.next_if(|(_, d)| d.is_whitespace()).is_some() {}
            match chars.peek().map(|&(_, d)| d) {
                Some(q @ ('"' | '\'')) => {
                    chars.next();
                    while chars.next_if(|(_, d)| *d != q).is_some() {}
                    chars.next();
                }
                _ => while chars.next_if(|(_, d)| !d.is_whitespace()).is_some() {},
            }
        }
    }
    names
}

fn inline_attributes(text: &str) -> Vec<String> {
    tags(text)
        .iter()
        .flat_map(|t| attribute_names(t))
        .filter(|n| n == "style" || (n.starts_with("on") && n.len() > 2))
        .collect()
}

/// Every `<script` and `<style` in the text, wherever it sits, carries the nonce placeholder.
fn without_nonce(text: &str) -> Vec<String> {
    ["<script", "<style"]
        .iter()
        .flat_map(|n| find_all(text, n))
        .filter(|&i| {
            let tag: String = text[i..].chars().take_while(|&c| c != '>').collect();
            !tag.contains("nonce=\"{{NONCE}}\"")
        })
        .map(|i| around(text, i))
        .collect()
}

#[test]
fn the_page_loads_no_external_resource() {
    assert!(external_urls(PAGE).is_empty(), "{:?}", external_urls(PAGE));
    assert!(css_urls(PAGE).is_empty(), "{:?}", css_urls(PAGE));
}

#[test]
fn the_page_has_no_dynamic_code_or_html_sink() {
    assert!(script_sinks(PAGE).is_empty(), "{:?}", script_sinks(PAGE));
}

#[test]
fn the_page_has_no_inline_style_or_event_handler_attribute() {
    assert!(inline_attributes(PAGE).is_empty(), "{:?}", inline_attributes(PAGE));
}

#[test]
fn every_inline_script_and_style_carries_the_nonce_placeholder() {
    assert!(without_nonce(PAGE).is_empty(), "{:?}", without_nonce(PAGE));
    assert_eq!(find_all(PAGE, "<script").len(), 1);
    assert_eq!(find_all(PAGE, "<style").len(), 1);
}

#[test]
fn the_scanners_see_the_page() {
    let t = tags(PAGE);
    assert!(t.len() > 20, "{} tags", t.len());
    assert!(t.iter().any(|x| x.starts_with("script")) && t.iter().any(|x| x.starts_with("style")));
    assert!(t.iter().flat_map(|x| attribute_names(x)).any(|n| n == "id"));
}

#[test]
fn each_guard_fails_on_a_trapped_sample() {
    for bad in [
        r#"<img src="http://x.test/a.png">"#,
        r#"<a href="HTTPS://x.test">"#,
        r#"<script src="//cdn.test/x.js"></script>"#,
        r#"<link href = '//cdn.test/x.css'>"#,
        "fetch(\"//cdn.test/x\")",
        "x = `//cdn.test/x`",
    ] {
        assert!(!external_urls(bad).is_empty(), "{bad}");
    }
    for fine in ["/* a comment // not a url */", "var a = b // c", "a = 'x'; // done", "'/api/document'"] {
        assert!(external_urls(fine).is_empty(), "{fine}");
    }
    for bad in ["a{background:url(x.png)}", "a{background:URL(x)}"] {
        assert!(!css_urls(bad).is_empty(), "{bad}");
    }
    for bad in [
        "el.innerHTML = x",
        "el.outerHTML=x",
        "el.insertAdjacentHTML('beforeend', x)",
        "document.write(x)",
        "document.writeln(x)",
        "eval(x)",
        "window.eval (x)",
        "new Function('return 1')",
        "new   Function ('a', 'return a')",
    ] {
        assert!(!script_sinks(bad).is_empty(), "{bad}");
    }
    for fine in ["retrieval(x)", "var evaluate = 1", "el.textContent = x", "new FunctionX()", "document.createElement('p')"] {
        assert!(script_sinks(fine).is_empty(), "{fine}");
    }
    for bad in [
        r#"<p style="color:red">x</p>"#,
        r#"<p STYLE = 'x'>"#,
        r#"<button onclick="go()">"#,
        r#"<body ONLOAD=go()>"#,
        r#"<input id="a" disabled onfocus = "x">"#,
        r#"<p title="a>b" style="c">"#,
    ] {
        assert!(!inline_attributes(bad).is_empty(), "{bad}");
    }
    for fine in [
        r#"<p class="style one" title="onclick=x">"#,
        r#"<script nonce="{{NONCE}}">var s = '<p style="x" onclick="y">';</script>"#,
        r#"<input id="a" data-one="1" disabled>"#,
        r#"<p>a <b>b</b></p>"#,
    ] {
        assert!(inline_attributes(fine).is_empty(), "{fine}: {:?}", inline_attributes(fine));
    }
    for bad in [
        "<script>x()</script>",
        "<style>a{}</style>",
        r#"<script nonce="abc">x</script>"#,
        r#"<SCRIPT src="a.js">"#,
        r#"<style nonce="{{NONCE}}">a{}</style><style>b{}</style>"#,
        r#"<script nonce="{{NONCE}}">var s = "<script>x</script>";</script>"#,
    ] {
        assert!(!without_nonce(bad).is_empty(), "{bad}");
    }
    for fine in [
        r#"<script nonce="{{NONCE}}">x()</script>"#,
        r#"<style nonce="{{NONCE}}">a{}</style><p>b</p>"#,
    ] {
        assert!(without_nonce(fine).is_empty(), "{fine}");
    }
}

fn tag_of(id: &str) -> String {
    let needle = format!("id=\"{id}\"");
    tags(PAGE).into_iter().find(|t| t.contains(&needle)).unwrap_or_else(|| panic!("no tag with {needle}"))
}

fn at(id: &str) -> usize {
    PAGE.find(&format!("id=\"{id}\"")).unwrap_or_else(|| panic!("no id {id}"))
}

fn has_attr(tag: &str, attr: &str) -> bool {
    attribute_names(tag).iter().any(|n| n == attr)
}

#[test]
fn the_masthead_tablist_wires_two_tabs_to_two_tabpanels() {
    let list = tag_of("tabs");
    assert!(list.contains("role=\"tablist\""), "{list}");
    assert!(at("tabs") > PAGE.find("<header").unwrap() && at("tabs") < PAGE.find("</header>").unwrap());

    let all = tags(PAGE);
    let roles = |role: &str| all.iter().filter(|t| t.contains(&format!("role=\"{role}\""))).count();
    assert_eq!(roles("tab"), 2);
    assert_eq!(roles("tabpanel"), 2);

    for (key, selected) in [("config", true), ("journal", false)] {
        let tab = tag_of(&format!("tab-{key}"));
        let panel = tag_of(&format!("panel-{key}"));
        assert!(tab.contains("role=\"tab\""), "{tab}");
        assert!(tab.contains(&format!("aria-controls=\"panel-{key}\"")), "{tab}");
        assert!(tab.contains(&format!("aria-selected=\"{selected}\"")), "{tab}");
        assert!(tab.contains(if selected { "tabindex=\"0\"" } else { "tabindex=\"-1\"" }), "{tab}");
        assert!(panel.contains("role=\"tabpanel\""), "{panel}");
        assert!(panel.contains(&format!("aria-labelledby=\"tab-{key}\"")), "{panel}");
        assert_eq!(has_attr(&panel, "hidden"), !selected, "{panel}");
    }
}

#[test]
fn each_panel_holds_its_own_sections_and_the_two_banners_stay_outside() {
    let (cfg, jr) = (at("panel-config"), at("panel-journal"));
    let end = at("foot");
    assert!(cfg < jr && jr < end);
    for id in ["n-dup", "n-canonical", "n-builtin", "view-readonly", "editor", "check", "n-accept", "btn-accept"] {
        assert!((cfg..jr).contains(&at(id)), "{id} belongs to the Configuration panel");
    }
    for id in ["journal", "journal-error", "journal-truncated", "journal-empty", "journal-body", "btn-journal-refresh"] {
        assert!((jr..end).contains(&at(id)), "{id} belongs to the Journal panel");
    }
    for id in ["view-notoken", "n-stopped", "tabs"] {
        assert!(at(id) < cfg, "{id} stays outside both panels");
    }
    assert!(at("btn-stop") > end, "the stop button is in the dock, outside both panels");
}

#[test]
fn the_tab_labels_come_from_the_string_table_and_the_keys_are_handled() {
    assert!(PAGE.contains("tabConfig: 'Configuration'") && PAGE.contains("tabJournal: 'Journal des droits'"));
    for empty in ["<span id=\"tab-config-label\"></span>", "<span id=\"tab-journal-label\"></span>", "<span id=\"btn-journal-refresh-label\"></span>"] {
        assert!(PAGE.contains(empty), "{empty}");
    }
    for key in ["'ArrowRight'", "'ArrowLeft'", "'Home'", "'End'"] {
        assert!(PAGE.contains(key), "{key}");
    }
}

#[test]
fn the_journal_is_fetched_on_demand_and_the_panel_never_reaches_the_address() {
    let from = PAGE.find("function load() {").expect("load");
    let to = from + PAGE[from + 1..].find("\n  function ").expect("next function");
    assert!(!PAGE[from..to].contains("loadJournal"), "load() must not fetch the journal");
    assert!(PAGE.contains("function switchPanel("));
    assert_eq!(find_all(PAGE, "history.").len(), 1);
    assert!(PAGE.contains("history.replaceState(null, '', location.pathname)"));
    for forbidden in ["location.hash =", "location.hash=", "location.search", "pushState", "location.assign", "location.replace"] {
        assert!(!PAGE.contains(forbidden), "{forbidden}");
    }
    assert_eq!(find_all(PAGE, "sessionStorage.setItem").len(), 1, "only the token is stored");
}
