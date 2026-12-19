//! GBNF grammar (llama.cpp style) for the sharkpipe Pipe DSL.
//! Kept in lock-step with `parse.rs`.

/// Complete GBNF grammar for the Pipe DSL, suitable for constrained decoding.
pub const PIPE_DSL_GBNF: &str = r##"# sharkpipe Pipe DSL grammar (GBNF, llama.cpp style)
root ::= ws sep* stmt (sep+ stmt)* sep* ws
sep ::= (space | comment)* ("|" | ";" | "\n") (space | comment)*
ws ::= (space | comment)*
space ::= " " | "\t" | "\r"
comment ::= "#" [^\n\r]*
stmt ::= command (space | comment)* "(" ws args? ws ")"
command ::= "open" | "summary" | "protocols" | "conversations" | "stats" | "endpoints" | "timeline" | "define" | "filter" | "select" | "limit" | "show" | "follow" | "findings" | "annotate" | "export" | "diff" | "budget"
args ::= arg (ws "," ws arg)* ws ","?
arg ::= name ws "=" ws value | value
name ::= [a-zA-Z_][a-zA-Z0-9_]*
value ::= string | "-"? number | bool | ident | list
bool ::= "true" | "false"
ident ::= [a-zA-Z_][a-zA-Z0-9_]* ("." [a-zA-Z_][a-zA-Z0-9_]*)*
list ::= "[" ws (value (ws "," ws value)* ws ","?)? ws "]"
number ::= [0-9]+ ("." [0-9]+)?
string ::= "\"" (esc | [^"\\\n\r])* "\"" | "'" (esc | [^'\\\n\r])* "'"
esc ::= "\\" ("\\" | "\"" | "'" | "n" | "t" | "r" | "x" [0-9a-fA-F] [0-9a-fA-F])
"##;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gbnf_lists_all_commands() {
        for cmd in [
            "open",
            "summary",
            "protocols",
            "conversations",
            "stats",
            "endpoints",
            "timeline",
            "define",
            "filter",
            "select",
            "limit",
            "show",
            "follow",
            "findings",
            "annotate",
            "export",
            "diff",
            "budget",
        ] {
            assert!(
                PIPE_DSL_GBNF.contains(&format!("\"{}\"", cmd)),
                "grammar missing command {}",
                cmd
            );
        }
    }
}
