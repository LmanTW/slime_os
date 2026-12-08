//! Which keys a subscription's key expression includes.
//!
//! A chunk of an expression is exact, `*` (one chunk) or `**` (any number of chunks, none included). A
//! chunk that starts with `@` is verbatim: only an identical chunk matches it, so neither wildcard takes one.
//! The expression is one the decoder took, so it holds no other wildcard. The walk allocates nothing and
//! backtracks to the latest `**` only.

fn split(text: &[u8]) -> (&[u8], Option<&[u8]>) {
    match text.iter().position(|&byte| byte == b'/') {
        Some(at) => (&text[..at], text.get(at + 1..)),
        None => (text, None),
    }
}

fn verbatim(chunk: &[u8]) -> bool {
    chunk.first() == Some(&b'@')
}

/// The rest of an expression or of a key after a chunk; `None` once the last chunk is taken.
type Rest<'a> = Option<&'a [u8]>;

/// Whether the keys `expression` names include `key`, which holds no wildcard.
pub fn includes(expression: &[u8], key: &[u8]) -> bool {
    let mut expr: Rest = Some(expression);
    let mut rest: Rest = Some(key);
    let mut star: Option<(Rest, Rest)> = None;
    loop {
        match (expr, rest) {
            (None, None) => return true,
            (Some(text), _) => {
                let (chunk, after) = split(text);
                if chunk == b"**" {
                    star = Some((after, rest));
                    expr = after;
                    continue;
                }
                if let Some(keys) = rest {
                    let (head, tail) = split(keys);
                    if chunk == head || (chunk == b"*" && !verbatim(head)) {
                        expr = after;
                        rest = tail;
                        continue;
                    }
                }
            }
            (None, Some(_)) => {}
        }
        match star {
            Some((after, Some(keys))) => {
                let (head, tail) = split(keys);
                if verbatim(head) {
                    return false;
                }
                star = Some((after, tail));
                expr = after;
                rest = tail;
            }
            _ => return false,
        }
    }
}
