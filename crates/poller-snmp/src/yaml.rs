//! Zero-panic YAML subset parser converting SNMP template YAML into `serde_json::Value`.

use crate::SnmpError;
use serde_json::{Map, Number, Value};

/// Parses a YAML document subset (mappings, sequences, flow maps/lists, scalars, comments)
/// into a `serde_json::Value`.
pub fn parse_yaml_to_value(input: &str) -> Result<Value, SnmpError> {
    let lines = preprocess_lines(input)?;
    if lines.is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    let (val, next_idx) = parse_block(&lines, 0, lines[0].indent)?;
    if next_idx < lines.len() {
        return Err(SnmpError::YamlParse(format!(
            "unexpected trailing YAML content at line {}",
            lines[next_idx].line_no
        )));
    }
    Ok(val)
}

#[derive(Debug, Clone)]
struct YamlLine {
    line_no: usize,
    indent: usize,
    text: String,
}

fn preprocess_lines(input: &str) -> Result<Vec<YamlLine>, SnmpError> {
    let mut out = Vec::new();
    for (idx, raw) in input.lines().enumerate() {
        let line_no = idx + 1;
        let no_cr = raw.trim_end_matches('\r');
        let stripped = strip_unquoted_comment(no_cr);
        let trimmed_end = stripped.trim_end();
        if trimmed_end.trim().is_empty() || trimmed_end.trim() == "---" {
            continue;
        }
        let indent = trimmed_end.bytes().take_while(|&b| b == b' ').count();
        if trimmed_end[..indent].contains('\t') {
            return Err(SnmpError::YamlParse(format!(
                "tab indentation not allowed at line {line_no}"
            )));
        }
        let text = trimmed_end[indent..].to_string();
        out.push(YamlLine {
            line_no,
            indent,
            text,
        });
    }
    Ok(out)
}

fn strip_unquoted_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for (i, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double && ch == '\\' {
            escaped = true;
            continue;
        }
        if !in_double && ch == '\'' {
            in_single = !in_single;
            continue;
        }
        if !in_single && ch == '"' {
            in_double = !in_double;
            continue;
        }
        if !in_single && !in_double && ch == '#' {
            let prev_ws = i == 0 || line[..i].ends_with(char::is_whitespace);
            if prev_ws {
                return &line[..i];
            }
        }
    }
    line
}

fn parse_block(
    lines: &[YamlLine],
    start: usize,
    expected_indent: usize,
) -> Result<(Value, usize), SnmpError> {
    if start >= lines.len() {
        return Ok((Value::Null, start));
    }
    let first = &lines[start];
    if first.text == "-" || first.text.starts_with("- ") {
        parse_sequence(lines, start, first.indent)
    } else {
        parse_mapping(lines, start, expected_indent)
    }
}

fn parse_sequence(
    lines: &[YamlLine],
    start: usize,
    seq_indent: usize,
) -> Result<(Value, usize), SnmpError> {
    let mut items = Vec::new();
    let mut idx = start;

    while idx < lines.len() {
        let line = &lines[idx];
        if line.indent < seq_indent {
            break;
        }
        if line.indent > seq_indent {
            return Err(SnmpError::YamlParse(format!(
                "unexpected indentation in sequence at line {}",
                line.line_no
            )));
        }
        if line.text != "-" && !line.text.starts_with("- ") {
            break;
        }

        let after_dash = line.text.strip_prefix('-').unwrap_or("").trim_start();
        if after_dash.is_empty() {
            idx += 1;
            if idx < lines.len() && lines[idx].indent > seq_indent {
                let (val, next_idx) = parse_block(lines, idx, lines[idx].indent)?;
                items.push(val);
                idx = next_idx;
            } else {
                items.push(Value::Null);
            }
            continue;
        }

        if after_dash.starts_with('{') || after_dash.starts_with('[') {
            items.push(parse_flow_or_scalar(after_dash, line.line_no)?);
            idx += 1;
            continue;
        }

        if split_key_value(after_dash).is_some() {
            let item_indent = line.indent + (line.text.len() - after_dash.len());
            let mut synthetic = Vec::new();
            synthetic.push(YamlLine {
                line_no: line.line_no,
                indent: item_indent,
                text: after_dash.to_string(),
            });
            idx += 1;
            while idx < lines.len() && lines[idx].indent > seq_indent {
                synthetic.push(lines[idx].clone());
                idx += 1;
            }
            let (map_val, consumed) = parse_block(&synthetic, 0, item_indent)?;
            if consumed < synthetic.len() {
                return Err(SnmpError::YamlParse(format!(
                    "unconsumed lines in sequence item at line {}",
                    synthetic[consumed].line_no
                )));
            }
            items.push(map_val);
            continue;
        }

        items.push(parse_flow_or_scalar(after_dash, line.line_no)?);
        idx += 1;
    }

    Ok((Value::Array(items), idx))
}

fn parse_mapping(
    lines: &[YamlLine],
    start: usize,
    map_indent: usize,
) -> Result<(Value, usize), SnmpError> {
    let mut map = Map::new();
    let mut idx = start;

    while idx < lines.len() {
        let line = &lines[idx];
        if line.indent < map_indent {
            break;
        }
        if line.indent > map_indent {
            return Err(SnmpError::YamlParse(format!(
                "unexpected indentation in mapping at line {}",
                line.line_no
            )));
        }
        if line.text == "-" || line.text.starts_with("- ") {
            break;
        }

        let (key_raw, val_raw) = split_key_value(&line.text).ok_or_else(|| {
            SnmpError::YamlParse(format!("expected key: value at line {}", line.line_no))
        })?;
        let key = unquote_key(key_raw);

        if val_raw.is_empty() {
            idx += 1;
            if idx < lines.len()
                && (lines[idx].indent > map_indent
                    || (lines[idx].indent == map_indent
                        && (lines[idx].text == "-" || lines[idx].text.starts_with("- "))))
            {
                let child_indent = lines[idx].indent;
                let (child_val, next_idx) = parse_block(lines, idx, child_indent)?;
                map.insert(key, child_val);
                idx = next_idx;
            } else {
                map.insert(key, Value::Null);
            }
        } else {
            let parsed_val = parse_flow_or_scalar(val_raw, line.line_no)?;
            map.insert(key, parsed_val);
            idx += 1;
        }
    }

    Ok((Value::Object(map), idx))
}

fn split_key_value(s: &str) -> Option<(&str, &str)> {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for (i, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double && ch == '\\' {
            escaped = true;
            continue;
        }
        if !in_double && ch == '\'' {
            in_single = !in_single;
            continue;
        }
        if !in_single && ch == '"' {
            in_double = !in_double;
            continue;
        }
        if !in_single && !in_double && ch == ':' {
            let after = &s[i + 1..];
            if after.is_empty() || after.starts_with(char::is_whitespace) {
                return Some((s[..i].trim(), after.trim()));
            }
        }
    }
    None
}

fn unquote_key(raw: &str) -> String {
    if raw.len() >= 2
        && ((raw.starts_with('"') && raw.ends_with('"'))
            || (raw.starts_with('\'') && raw.ends_with('\'')))
    {
        raw[1..raw.len() - 1].to_string()
    } else {
        raw.to_string()
    }
}

fn parse_flow_or_scalar(raw: &str, line_no: usize) -> Result<Value, SnmpError> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        return parse_flow_map(&trimmed[1..trimmed.len() - 1], line_no);
    }
    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        return parse_flow_list(&trimmed[1..trimmed.len() - 1], line_no);
    }
    Ok(parse_scalar(trimmed))
}

fn parse_flow_map(inner: &str, line_no: usize) -> Result<Value, SnmpError> {
    let mut map = Map::new();
    for entry in split_flow_items(inner) {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let (k, v) = split_key_value(entry).ok_or_else(|| {
            SnmpError::YamlParse(format!("invalid flow map entry '{entry}' at line {line_no}"))
        })?;
        map.insert(unquote_key(k), parse_flow_or_scalar(v, line_no)?);
    }
    Ok(Value::Object(map))
}

fn parse_flow_list(inner: &str, line_no: usize) -> Result<Value, SnmpError> {
    let mut items = Vec::new();
    for entry in split_flow_items(inner) {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        items.push(parse_flow_or_scalar(entry, line_no)?);
    }
    Ok(Value::Array(items))
}

fn split_flow_items(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut depth_brace = 0usize;
    let mut depth_bracket = 0usize;
    let mut start = 0usize;

    for (i, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double && ch == '\\' {
            escaped = true;
            continue;
        }
        if !in_double && ch == '\'' {
            in_single = !in_single;
            continue;
        }
        if !in_single && ch == '"' {
            in_double = !in_double;
            continue;
        }
        if !in_single && !in_double {
            match ch {
                '{' => depth_brace += 1,
                '}' => depth_brace = depth_brace.saturating_sub(1),
                '[' => depth_bracket += 1,
                ']' => depth_bracket = depth_bracket.saturating_sub(1),
                ',' if depth_brace == 0 && depth_bracket == 0 => {
                    out.push(&s[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
        }
    }
    out.push(&s[start..]);
    out
}

fn parse_scalar(s: &str) -> Value {
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        let unescaped = s[1..s.len() - 1]
            .replace("\\\"", "\"")
            .replace("\\\\", "\\");
        return Value::String(unescaped);
    }
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        return Value::String(s[1..s.len() - 1].replace("''", "'"));
    }

    match s {
        "null" | "~" => Value::Null,
        "true" | "True" | "TRUE" => Value::Bool(true),
        "false" | "False" | "FALSE" => Value::Bool(false),
        _ => {
            if let Ok(i) = s.parse::<i64>() {
                return Value::Number(Number::from(i));
            }
            if let Ok(u) = s.parse::<u64>() {
                return Value::Number(Number::from(u));
            }
            if let Ok(f) = s.parse::<f64>()
                && let Some(num) = Number::from_f64(f)
            {
                return Value::Number(num);
            }
            Value::String(s.to_string())
        }
    }
}
