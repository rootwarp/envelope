use super::*;

/// An input and the Go result: the bytes, or the offset of the error.
type Case = (&'static [u8], Result<&'static [u8], usize>);

#[test]
fn test_decode_go_cases_give_the_go_result() {
    // Each expected result is the output of base64.StdEncoding.Decode of Go
    // 1.26.6 for the same input.
    let cases: &[Case] = &[
        (b"", Ok(b"")),
        (b"AAAA", Ok(&[0, 0, 0])),
        (b"AAECAw==", Ok(&[0, 1, 2, 3])),
        (b"AAECAwQ=", Ok(&[0, 1, 2, 3, 4])),
        (b"AB==", Ok(&[0x00])),
        (b"ABC=", Ok(&[0x00, 0x10])),
        (b"A", Err(0)),
        (b"AB", Err(0)),
        (b"ABC", Err(0)),
        (b"AAAAA", Err(4)),
        (b"=", Err(0)),
        (b"A===", Err(1)),
        (b"AA=", Err(3)),
        (b"AA=A", Err(2)),
        (b"AA==A", Err(4)),
        (b"AA==\n", Ok(&[0x00])),
        (b"AA\n==", Ok(&[0x00])),
        (b"AA=\n=", Ok(&[0x00])),
        (b"AA\r\nAA", Ok(&[0, 0, 0])),
        (b"AA!A", Err(2)),
        (b"AAAA!", Err(4)),
        (b"AAAA====", Err(4)),
        (b"AAA=\nA", Err(5)),
        (b"\n", Ok(b"")),
        (b"AA=\n", Err(4)),
        (b"AAAAAAAA!", Err(8)),
        (b"AAAAAAAAAAAA", Ok(&[0; 9])),
        (b"-_AA", Err(0)),
        (b"AAAA\xff", Err(4)),
    ];
    for (input, want) in cases {
        let got = decode(input);
        assert_eq!(
            got.as_deref().map_err(|offset| *offset),
            want.map_err(|offset| offset),
            "input {:?}",
            String::from_utf8_lossy(input)
        );
    }
}

#[test]
fn test_decode_each_alphabet_byte_round_trips() {
    let bytes: Vec<u8> = (0..=255).collect();
    let text = encode(&bytes);
    assert_eq!(decode(text.as_bytes()).as_deref(), Ok(&bytes[..]));
}

#[test]
fn test_encode_gives_standard_base64_with_padding() {
    assert_eq!(encode(b""), "");
    assert_eq!(encode(&[0xfb]), "+w==");
    assert_eq!(encode(&[0xfb, 0xff]), "+/8=");
    assert_eq!(encode(&[0, 1, 2]), "AAEC");
    let digest: Vec<u8> = (0..32).collect();
    assert_eq!(
        encode(&digest),
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
    );
}
