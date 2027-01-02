use crate::cbor::{encode_array_header, encode_bytes, encode_map_header, encode_text, encode_uint};

pub fn encode_policy(
    purpose: &str,
    version: u64,
    keys: &[(String, crate::format::Pair)],
    rules: &[(String, Vec<String>, u64)],
    revoked: &[Vec<u8>],
) -> Vec<u8> {
    let mut pairs = vec![
        text_pair("format", "segl-policy-2"),
        (text_key("keys"), {
            let mut sorted = keys.to_vec();
            sorted.sort_by(|a, b| text_key(&a.0).cmp(&text_key(&b.0)));
            let mut v = Vec::new();
            encode_map_header(&mut v, sorted.len() as u64);
            for (id, raw) in sorted {
                v.extend_from_slice(&text_key(&id));
                encode_map_header(&mut v, 2);
                v.extend_from_slice(&text_key("xmss"));
                encode_bytes(&mut v, &raw.xmss);
                v.extend_from_slice(&text_key("openpgp"));
                encode_bytes(&mut v, &raw.pgp);
            }
            v
        }),
        text_pair("purpose", purpose),
        (text_key("revoked"), {
            let mut v = Vec::new();
            encode_array_header(&mut v, revoked.len() as u64);
            for fp in revoked {
                encode_bytes(&mut v, fp);
            }
            v
        }),
        (text_key("rules"), {
            let mut v = Vec::new();
            encode_array_header(&mut v, rules.len() as u64);
            for (containers, key_ids, threshold) in rules {
                let mut rp = vec![
                    text_pair("containers", containers),
                    (text_key("keys"), {
                        let mut a = Vec::new();
                        encode_array_header(&mut a, key_ids.len() as u64);
                        for id in key_ids {
                            encode_text(&mut a, id);
                        }
                        a
                    }),
                    (text_key("threshold"), {
                        let mut n = Vec::new();
                        encode_uint(&mut n, *threshold);
                        n
                    }),
                ];
                rp.sort_by(|a, b| a.0.cmp(&b.0));
                encode_map_header(&mut v, rp.len() as u64);
                for (k, val) in rp {
                    v.extend_from_slice(&k);
                    v.extend_from_slice(&val);
                }
            }
            v
        }),
        (text_key("version"), {
            let mut n = Vec::new();
            encode_uint(&mut n, version);
            n
        }),
    ];
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = Vec::new();
    encode_map_header(&mut out, pairs.len() as u64);
    for (k, v) in pairs {
        out.extend_from_slice(&k);
        out.extend_from_slice(&v);
    }
    out
}

fn text_key(name: &str) -> Vec<u8> {
    let mut k = Vec::new();
    encode_text(&mut k, name);
    k
}

fn text_pair(name: &str, value: &str) -> (Vec<u8>, Vec<u8>) {
    let mut v = Vec::new();
    encode_text(&mut v, value);
    (text_key(name), v)
}
