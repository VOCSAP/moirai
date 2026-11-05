//! Static guards on the page compiled into the binary. The content security
//! policy blocks what these look for; the guards keep it from being written.
//! Each guard is shown to fail on a trapped sample before it is trusted.

use std::collections::BTreeSet;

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
    assert_eq!(roles("tab"), 4, "two masthead tabs and two journal sub-tabs");
    assert_eq!(roles("tabpanel"), 4);
    assert_eq!(roles("tablist"), 2);

    for (key, selected) in [("rights", true), ("refusals", false)] {
        let tab = tag_of(&format!("sub-{key}"));
        let panel = tag_of(&format!("jsub-{key}"));
        assert!(tab.contains(&format!("aria-controls=\"jsub-{key}\"")), "{tab}");
        assert!(tab.contains(&format!("aria-selected=\"{selected}\"")), "{tab}");
        assert!(panel.contains(&format!("aria-labelledby=\"sub-{key}\"")), "{panel}");
        assert_eq!(has_attr(&panel, "hidden"), !selected, "{panel}");
        assert!(at("panel-journal") < at(&format!("sub-{key}")) && at(&format!("sub-{key}")) < at("foot"));
    }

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
    for (lang, config, journal) in [("fr", "Configuration", "Journal"), ("en", "Configuration", "Journal")] {
        let entries = entries(table(PAGE, lang).unwrap());
        let value = |key: &str| entries.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone());
        assert_eq!(value("tabConfig"), Some(format!("\"{config}\"")), "{lang}");
        assert_eq!(value("tabJournal"), Some(format!("\"{journal}\"")), "{lang}");
    }
    for (id, key) in [("tab-config-label", "tabConfig"), ("tab-journal-label", "tabJournal"), ("btn-journal-refresh-label", "journalRefresh")] {
        let tag = tag_of(id);
        assert_eq!(attr_value(&tag, "data-i18n").as_deref(), Some(key), "{tag}");
    }
    for key in ["'ArrowRight'", "'ArrowLeft'", "'Home'", "'End'"] {
        assert!(PAGE.contains(key), "{key}");
    }
}

#[test]
fn every_refusal_code_rm_gives_a_target_has_a_reason_in_both_languages() {
    use moira::error::Code;
    let codes = [
        Code::Path, Code::Fs, Code::Reparse, Code::TooLarge, Code::Io, Code::Changed, Code::Protected, Code::Revoked,
        Code::NotGranted, Code::Expired, Code::Busy, Code::NoTrash, Code::MovedIn,
    ];
    for lang in ["fr", "en"] {
        let entries = entries(table(PAGE, lang).unwrap());
        for code in codes {
            let key = format!("reason_{}", code.as_str().trim_start_matches("MOIRA-E-").replace('-', "_"));
            assert!(entries.iter().any(|(k, _)| *k == key), "{lang}: {key}");
        }
    }
}

#[test]
fn the_journal_is_fetched_on_demand_and_the_panel_never_reaches_the_address() {
    let from = PAGE.find("function load() {").expect("load");
    let to = from + PAGE[from + 1..].find("\n  function ").expect("next function");
    assert!(!PAGE[from..to].contains("loadJournal"), "load() must not fetch the journal");
    assert!(!PAGE[from..to].contains("loadRefusals"), "load() must not fetch the refusals");
    assert!(PAGE.contains("function loadSub()") && PAGE.contains("if (changed) loadSub();"), "a sub-tab is fetched when it opens");
    assert!(PAGE.contains("function switchPanel("));
    assert_eq!(find_all(PAGE, "history.").len(), 1);
    assert!(PAGE.contains("history.replaceState(null, '', location.pathname)"));
    for forbidden in ["location.hash =", "location.hash=", "location.search", "pushState", "location.assign", "location.replace"] {
        assert!(!PAGE.contains(forbidden), "{forbidden}");
    }
    assert_eq!(find_all(PAGE, "sessionStorage.setItem").len(), 2, "only the token and the language are stored");
    assert!(PAGE.contains("sessionStorage.setItem('moira-ui-token', t)"));
    assert!(PAGE.contains("var LANG_KEY = 'moira-ui-lang'") && PAGE.contains("sessionStorage.setItem(LANG_KEY, lang)"));
}

// ---------- languages ----------

/// The lines of one language table: between `    <lang>: {` and the closing brace at the same depth.
fn table<'a>(text: &'a str, lang: &str) -> Option<&'a str> {
    let open = format!("\n    {lang}: {{\n");
    let from = text.find(&open)? + open.len();
    let to = from + text[from..].find("\n    }")?;
    Some(&text[from..to])
}

/// One entry per line, six spaces in: `key: value`.
fn entries(table: &str) -> Vec<(String, String)> {
    table
        .lines()
        .filter_map(|line| {
            let body = line.strip_prefix("      ").filter(|b| !b.starts_with(' '))?;
            let (key, value) = body.split_once(": ")?;
            key.chars().all(is_ident).then(|| (key.to_string(), value.trim_end_matches(',').to_string()))
        })
        .collect()
}

fn arity(value: &str) -> Option<usize> {
    let params = value.strip_prefix("function (")?.split_once(')')?.0;
    Some(params.split(',').filter(|p| !p.trim().is_empty()).count())
}

fn is_empty_value(value: &str) -> bool {
    if value.starts_with("function (") {
        return !value.contains("return ") || value.contains("return \"\"");
    }
    value.len() < 3 || !value.starts_with('"') || !value.ends_with('"') || value[1..value.len() - 1].trim().is_empty()
}

fn attr_value(tag: &str, name: &str) -> Option<String> {
    let needle = format!(" {name}=\"");
    let from = tag.find(&needle)? + needle.len();
    Some(tag[from..].split('"').next()?.to_string())
}

/// Problems that keep the two tables from being the same table in two languages.
fn table_problems(text: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let mut all = Vec::new();
    for lang in ["fr", "en"] {
        let Some(raw) = table(text, lang) else {
            problems.push(format!("{lang}: no table"));
            continue;
        };
        let list = entries(raw);
        if raw.lines().count() != list.len() {
            problems.push(format!("{lang}: a line is not one `key: value` entry"));
        }
        let mut seen = BTreeSet::new();
        for (key, value) in &list {
            if !seen.insert(key.clone()) {
                problems.push(format!("{lang}: {key} twice"));
            }
            if is_empty_value(value) {
                problems.push(format!("{lang}: {key} is empty"));
            }
        }
        all.push(list);
    }
    if let [fr, en] = &all[..] {
        for (key, value) in fr {
            match en.iter().find(|(k, _)| k == key) {
                None => problems.push(format!("{key}: not in en")),
                Some((_, other)) if arity(value) != arity(other) => {
                    problems.push(format!("{key}: arity {:?} in fr, {:?} in en", arity(value), arity(other)));
                }
                Some(_) => {}
            }
        }
        for (key, _) in en {
            if !fr.iter().any(|(k, _)| k == key) {
                problems.push(format!("{key}: not in fr"));
            }
        }
    }
    problems
}

/// Keys named by `data-i18n` and `data-i18n-attr` in the markup.
fn markup_keys(text: &str) -> Vec<String> {
    let mut keys = Vec::new();
    for tag in tags(text) {
        keys.extend(attr_value(&tag, "data-i18n"));
        if let Some(list) = attr_value(&tag, "data-i18n-attr") {
            keys.extend(list.split(';').filter_map(|pair| pair.split_once(':')).map(|(_, key)| key.to_string()));
        }
    }
    keys
}

/// Keys the script asks for with `t('key')` or `K('key')`, and the prefixes of `t('prefix_' + x)`.
fn script_keys(text: &str) -> (Vec<String>, Vec<String>) {
    let (mut exact, mut prefixes) = (Vec::new(), Vec::new());
    for name in ["t", "K"] {
        let open = format!("{name}('");
        for i in find_all(text, &open) {
            if text[..i].chars().next_back().is_some_and(is_ident) || !text[i..].starts_with(&open) {
                continue;
            }
            let rest = &text[i + open.len()..];
            let Some(end) = rest.find('\'') else { continue };
            match rest[end + 1..].chars().next() {
                Some(')' | ',') => exact.push(rest[..end].to_string()),
                _ => prefixes.push(rest[..end].to_string()),
            }
        }
    }
    (exact, prefixes)
}

/// Keys the markup or the script use that one of the tables lacks.
fn unknown_keys(text: &str) -> Vec<String> {
    let keys = |lang: &str| -> BTreeSet<String> {
        table(text, lang).map(|t| entries(t).into_iter().map(|(k, _)| k).collect()).unwrap_or_default()
    };
    let (fr, en) = (keys("fr"), keys("en"));
    let known = |k: &str| fr.contains(k) && en.contains(k);
    let mut missing: Vec<String> = markup_keys(text).into_iter().filter(|k| !known(k)).collect();
    let (exact, prefixes) = script_keys(text);
    missing.extend(exact.into_iter().filter(|k| !known(k)));
    let covered = |set: &BTreeSet<String>, p: &str| set.iter().any(|k| k.starts_with(p));
    missing.extend(prefixes.into_iter().filter(|p| !covered(&fr, p) || !covered(&en, p)).map(|p| format!("{p}*")));
    missing
}

const FRENCH_MARKS: &str = "àâäçéèêëîïôöùûüÿœæÀÂÄÇÉÈÊËÎÏÔÖÙÛÜŸŒÆ«»";

/// French letters or quotation marks anywhere in `text` once the French table is taken out.
fn french_outside_its_table(text: &str) -> Vec<String> {
    let rest = match table(text, "fr") {
        Some(fr) => text.replacen(fr, "", 1),
        None => text.to_string(),
    };
    rest.char_indices().filter(|(_, c)| FRENCH_MARKS.contains(*c)).map(|(i, _)| around(&rest, i)).collect()
}

/// Text nodes of the markup, outside `<script>`, `<style>` and comments.
fn text_nodes(text: &str) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut at = 0;
    while at < text.len() {
        let Some(rel) = text[at..].find('<') else {
            out.push(text[at..].trim().to_string());
            break;
        };
        let start = at + rel;
        out.push(text[at..start].trim().to_string());
        if text[start..].starts_with("<!--") {
            at = text[start..].find("-->").map_or(text.len(), |i| start + i + 3);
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
        let name: String = text[start + 1..end].chars().take_while(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase();
        at = end + 1;
        if name == "script" || name == "style" {
            at = lower[at.min(lower.len())..].find(&format!("</{name}")).map_or(text.len(), |i| at + i);
        }
    }
    out.retain(|s| !s.is_empty());
    out
}

/// Names that are not translated: the product name, the mode and scope identifiers, the language codes.
const IDENTIFIERS: [&str; 8] = ["moira", "touched", "created", "protected", "self", "tree", "FR", "EN"];

fn untranslated_text(text: &str) -> Vec<String> {
    text_nodes(text).into_iter().filter(|t| !IDENTIFIERS.contains(&t.as_str())).collect()
}

fn literal_text_attributes(text: &str) -> Vec<String> {
    tags(text)
        .iter()
        .flat_map(|t| attribute_names(t))
        .filter(|n| matches!(n.as_str(), "aria-label" | "title" | "placeholder" | "alt"))
        .collect()
}

#[test]
fn both_language_tables_have_the_same_keys_the_same_arity_and_no_empty_value() {
    assert_eq!(table_problems(PAGE), Vec::<String>::new());
    for lang in ["fr", "en"] {
        let n = entries(table(PAGE, lang).unwrap()).len();
        assert!(n > 150, "{lang}: {n} entries, the scanner sees the table");
    }
}

#[test]
fn every_key_the_markup_or_the_script_uses_exists_in_both_tables() {
    assert_eq!(unknown_keys(PAGE), Vec::<String>::new());
    assert!(markup_keys(PAGE).len() > 50, "the scanner sees the keyed markup");
    let (exact, prefixes) = script_keys(PAGE);
    assert!(exact.len() > 40 && !prefixes.is_empty(), "the scanner sees the script calls");
}

#[test]
fn no_french_text_remains_in_the_markup_or_the_script_outside_the_french_table() {
    assert_eq!(french_outside_its_table(PAGE), Vec::<String>::new());
    assert_eq!(untranslated_text(PAGE), Vec::<String>::new());
    assert_eq!(literal_text_attributes(PAGE), Vec::<String>::new());
    assert!(text_nodes(PAGE).iter().any(|t| t == "moira"), "the scanner sees the markup text");
}

#[test]
fn the_masthead_carries_a_language_switch_that_names_languages_and_shows_no_flag() {
    let group = tag_of("lang-switch");
    assert!(group.contains("role=\"radiogroup\"") && group.contains("aria-label:langLabel"), "{group}");
    assert!(at("lang-switch") > PAGE.find("<header").unwrap() && at("lang-switch") < PAGE.find("</header>").unwrap());
    for (id, lang) in [("lang-fr", "fr"), ("lang-en", "en")] {
        let radio = tag_of(id);
        assert!(radio.contains("type=\"radio\"") && radio.contains("name=\"ui-lang\""), "{radio}");
        assert!(radio.contains(&format!("value=\"{lang}\"")) && radio.contains("aria-label:"), "{radio}");
    }
    assert!(!PAGE.chars().any(|c| ('\u{1F1E6}'..='\u{1F1FF}').contains(&c)), "a flag names a country, not a language");
}

#[test]
fn the_language_is_detected_from_the_browser_and_a_switch_makes_no_request() {
    assert!(PAGE.contains("<html lang=\"en\">"), "English until the script has chosen");
    for needle in ["navigator.languages", "navigator.language", "document.documentElement.lang = S.lang"] {
        assert!(PAGE.contains(needle), "{needle}");
    }
    let from = PAGE.find("function detectLanguage() {").expect("detectLanguage");
    let to = from + PAGE[from + 1..].find("\n  function ").expect("next function");
    assert!(PAGE[from..to].contains("return 'en'"), "English is the fallback");
    let from = PAGE.find("function applyLanguage(lang) {").expect("applyLanguage");
    let to = from + PAGE[from + 1..].find("\n  function ").expect("next function");
    let body = &PAGE[from..to];
    for forbidden in ["call(", "fetch(", "load(", "loadJournal", "scheduleValidate", "onEdit("] {
        assert!(!body.contains(forbidden), "applyLanguage must not reach {forbidden}");
    }
}

#[test]
fn each_language_guard_fails_on_a_trapped_sample() {
    let page = |fr: &str, en: &str| format!("<p></p>\n  var STRINGS = {{\n    fr: {{\n{fr}\n    }},\n    en: {{\n{en}\n    }}\n  }};\n");
    let one = "      a: \"Un\",\n      b: function (x) { return \"Y\" + x; }";
    let other = "      a: \"One\",\n      b: function (x) { return \"Z\" + x; }";
    assert!(table_problems(&page(one, other)).is_empty(), "{:?}", table_problems(&page(one, other)));
    for (fr, en) in [
        (one, "      a: \"One\""),
        ("      a: \"Un\"", other),
        (one, "      a: \"One\",\n      b: function (x, y) { return x; }"),
        (one, "      a: \"\",\n      b: function (x) { return \"Z\"; }"),
        (one, "      a: \"One\",\n      b: function (x) { return \"\"; }"),
        (one, "      a: 'One',\n      b: function (x) { return \"Z\"; }"),
        ("      a: \"Un\",\n      a: \"Deux\",\n      b: function (x) { return \"Y\"; }", other),
        ("      a: \"Un\",\n      oops", other),
    ] {
        assert!(!table_problems(&page(fr, en)).is_empty(), "{fr} / {en}");
    }
    assert!(!table_problems("no tables here").is_empty());

    let tables = page(one, other);
    for fine in ["<p data-i18n=\"a\"></p>", "<p data-i18n-attr=\"aria-label:a;title:b\"></p>", "t('a')", "K('b', 1)", "t('a' + x)"] {
        assert!(unknown_keys(&format!("{tables}{fine}")).is_empty(), "{fine}");
    }
    for bad in ["<p data-i18n=\"zz\"></p>", "<p data-i18n-attr=\"aria-label:zz\"></p>", "t('zz')", "K('zz', 1)", "t('zz_' + x)"] {
        assert!(!unknown_keys(&format!("{tables}{bad}")).is_empty(), "{bad}");
    }
    assert!(!unknown_keys(&format!("{}<p data-i18n=\"b\"></p>", page(one, "      a: \"One\""))).is_empty(), "a key missing from one table");

    assert!(french_outside_its_table(&page("      a: \"é\"", "      a: \"e\"")).is_empty());
    for bad in [page("      a: \"e\"", "      a: \"é\""), page("      a: \"e\"", "      a: \"e\"").replace("<p></p>", "<p>Contrôle</p>"), "var s = 'à';".to_string(), "<p>« a »</p>".to_string()] {
        assert!(!french_outside_its_table(&bad).is_empty(), "{bad}");
    }

    assert_eq!(text_nodes("<p>a <b>b</b></p><!-- c <d> --><script nonce=\"x\">y < z</script><style>s{}</style>e"), ["a", "b", "e"]);
    assert_eq!(text_nodes("<p title=\"a>b\">x</p>"), ["x"]);
    assert_eq!(untranslated_text("<p>Recharger</p>"), ["Recharger"]);
    assert_eq!(untranslated_text("<h1>moira<small></small></h1><span><i></i>touched</span>"), Vec::<String>::new());
    assert!(untranslated_text("<title></title><p data-i18n=\"a\"></p>").is_empty());
    for bad in ["<p aria-label=\"x\">", "<input placeholder='x'>", "<button title=\"x\">", "<img alt=\"x\">"] {
        assert!(!literal_text_attributes(bad).is_empty(), "{bad}");
    }
    for fine in ["<title data-i18n=\"a\"></title>", "<p data-i18n-attr=\"aria-label:a\" aria-labelledby=\"h\">", "<p class=\"title\">"] {
        assert!(literal_text_attributes(fine).is_empty(), "{fine}");
    }
}
