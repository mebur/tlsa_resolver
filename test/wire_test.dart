import 'dart:convert';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tlsa_resolver/src/dnssec/crypto.dart';
import 'package:tlsa_resolver/src/wire/message.dart';
import 'package:tlsa_resolver/src/wire/rdata.dart';
import 'package:tlsa_resolver/tlsa_resolver.dart';

Uint8List _hex(String s) => Uint8List.fromList([
  for (var i = 0; i < s.length; i += 2)
    int.parse(s.substring(i, i + 2), radix: 16),
]);

void main() {
  group('DnsName', () {
    test('parses and prints presentation format', () {
      expect(DnsName.parse('Example.COM').toString(), 'Example.COM.');
      expect(DnsName.parse('a\\.b.example.').labelCount, 2);
      expect(DnsName.parse('\\001.z.example').labels.first, [1]);
      expect(DnsName.parse('.').isRoot, isTrue);
    });

    test('compares case-insensitively', () {
      expect(
        DnsName.parse('WWW.Example.com'),
        DnsName.parse('www.example.COM.'),
      );
      expect(
        DnsName.parse('WWW.Example.com').hashCode,
        DnsName.parse('www.example.com').hashCode,
      );
    });

    test('sorts in canonical order (RFC 4034 §6.1)', () {
      final ordered = [
        'example',
        'a.example',
        'yljkjljk.a.example',
        'Z.a.example',
        'zABC.a.EXAMPLE',
        'z.example',
        '\\001.z.example',
        '*.z.example',
        '\\200.z.example',
      ].map(DnsName.parse).toList();
      final shuffled = [...ordered.reversed]..sort();
      expect(
        shuffled.map((e) => e.toString()),
        ordered.map((e) => e.toString()),
      );
    });

    test('escapes bytes that do not print', () {
      const text = r'a\.b\\c\007\255.example.';
      final name = DnsName.parse(text);
      expect(name.labels.first, [0x61, 0x2e, 0x62, 0x5c, 0x63, 7, 255]);
      expect('$name', text);
    });

    test('rejects a trailing backslash', () {
      expect(() => DnsName.parse(r'example.test\'), throwsFormatException);
    });

    test('rejects oversize labels', () {
      expect(() => DnsName.parse('${'a' * 64}.example'), throwsFormatException);
    });
  });

  group('DnsMessage', () {
    test('query carries DO and CD', () {
      final q = DnsMessage.buildQuery(
        DnsName.parse('example.com'),
        RRType.tlsa,
        id: 0x1234,
      );
      final m = DnsMessage.parse(q);
      expect(m.id, 0x1234);
      expect(m.flags & 0x0010, isNot(0)); // CD
      final opt = m.additional.single;
      expect(opt.type, RRType.opt);
      expect(opt.ttl & 0x8000, isNot(0)); // DO
      expect(opt.cls, 1232); // UDP payload size (RFC 9715)
    });

    test('expands compressed names inside RDATA', () {
      // Response to example.com CNAME with target www.<ptr to example.com>.
      final bytes = <int>[
        0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0,
        7, ...ascii.encode('example'), 3, ...ascii.encode('com'), 0, // @12
        0, 5, 0, 1,
        0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 6,
        3, ...ascii.encode('www'), 0xc0, 12,
      ];
      final m = DnsMessage.parse(Uint8List.fromList(bytes));
      final cname = m.answers.single;
      expect(cname.name, DnsName.parse('example.com'));
      expect(
        readRdataName(cname.rdata, 0).$1,
        DnsName.parse('www.example.com'),
      );
    });

    test('rejects compression loops', () {
      final bytes = <int>[
        0,
        1,
        0x81,
        0x80,
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        0,
        0xc0,
        12,
        0,
        1,
        0,
        1,
      ];
      expect(
        () => DnsMessage.parse(Uint8List.fromList(bytes)),
        throwsFormatException,
      );
    });

    test('stops reading a name once it is too long', () {
      // 300 one-byte labels, then a byte that is no label: the name must be
      // refused for its length, before the reader gets that far.
      final message = Uint8List.fromList([
        0, 0, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, //
        for (var i = 0; i < 300; i++) ...[1, 0x61],
        0x80,
      ]);
      expect(
        () => DnsMessage.parse(message),
        throwsA(
          isA<FormatException>().having(
            (e) => e.message,
            'message',
            contains('longer than 255'),
          ),
        ),
      );
    });

    test('rejects compression pointers that point forward', () {
      // The question name points past itself, to a name after the question.
      // Only pointers to earlier names are allowed, which also rules out loops.
      final bytes = <int>[
        0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0,
        0xc0, 18, 0, 1, 0, 1, // @12
        3, ...ascii.encode('com'), 0, // @18
      ];
      expect(
        () => DnsMessage.parse(Uint8List.fromList(bytes)),
        throwsFormatException,
      );
    });
  });

  test('records and types print readably', () {
    final record = ResourceRecord(
      DnsName.parse('example.test.'),
      65280,
      DnsClass.internet,
      60,
      Uint8List(3),
    );
    expect('$record', 'example.test. 60 TYPE65280 (3 bytes)');
    expect(RRType.name(RRType.tlsa), 'TLSA');
  });

  test('names inside RDATA are signed in lower case (RFC 4034 §6.2)', () {
    ResourceRecord mx(String host) => ResourceRecord(
      DnsName.parse('example.test.'),
      RRType.mx,
      DnsClass.internet,
      60,
      Uint8List.fromList([0x41, 0x42, ...DnsName.parse(host).toWire()]),
    );
    // The preference (here the letters AB) is not a name and stays as it is.
    expect(
      mx('MAIL.Example.TEST.').canonicalRdata,
      mx('mail.example.test.').rdata,
    );
  });

  group('DNSSEC primitives', () {
    test('byte strings sort before longer ones they start', () {
      expect(compareBytes([1, 2], [1, 2, 0]), isNegative);
      expect(compareBytes([1, 2, 0], [1, 2]), isPositive);
      expect(compareBytes([1, 3], [1, 2, 0]), isPositive);
      expect(compareBytes([1, 2], [1, 2]), 0);
    });

    test('NSEC3 hash (RFC 5155 Appendix A)', () {
      final salt = _hex('aabbccdd');
      expect(
        base32HexEncode(nsec3Hash(DnsName.parse('example'), salt, 12)),
        '0p9mhaveqvm6t7vbl5lop2u3t2rp3tom',
      );
      expect(
        base32HexEncode(nsec3Hash(DnsName.parse('a.example'), salt, 12)),
        '35mthgpgcu1qg68fab165klnsnk3dpvl',
      );
    });

    test('base32hex round trip', () {
      final data = _hex('00ff10203040506070809a');
      expect(
        base32HexDecode(
          Uint8List.fromList(ascii.encode(base32HexEncode(data))),
        ),
        data,
      );
    });

    test('key tag and DS digest (RFC 4034 §5.4)', () {
      final key = Dnskey.fromRecord(
        ResourceRecord(
          DnsName.parse('dskey.example.com'),
          RRType.dnskey,
          1,
          86400,
          Uint8List.fromList([
            1,
            0,
            3,
            5,
            ...base64.decode(
              'AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMz'
              'NXxeYCmZDRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJ'
              'BjEVv5f2wwjM9XzcnOf+EPbtG9DMBmADjFDc2w/rljwvFw==',
            ),
          ]),
        ),
      );
      expect(key.keyTag, 60485);
      final ds = Ds(
        60485,
        5,
        1,
        _hex('2bb183af5f22588179a53b0a98631fad1a292118'),
      );
      expect(dsMatchesKey(ds, key, DnsName.parse('dskey.example.com')), isTrue);
    });

    test('RRSIG validity uses serial arithmetic', () {
      final sig = Rrsig.fromRecord(
        ResourceRecord(
          DnsName.root,
          RRType.rrsig,
          1,
          0,
          Uint8List.fromList([
            0,
            1,
            8,
            0,
            0,
            0,
            0,
            0,
            0x80,
            0,
            0,
            10,
            0x7f,
            0xff,
            0xff,
            0xf0,
            0,
            0,
            0,
            1,
          ]),
        ),
      );
      expect(sig.isValidAt(0x7ffffff5), isTrue);
      expect(sig.isValidAt(0x80000005), isTrue);
      expect(sig.isValidAt(0x80000010), isFalse);
    });
  });
}
