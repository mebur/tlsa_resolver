import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tlsa_resolver/src/wire/message.dart';
import 'package:tlsa_resolver/tlsa_resolver.dart';

import 'support/fake_dns.dart';

/// A resolver on 127.0.0.1 that answers UDP queries with [udpAnswer] and
/// TCP queries with [tcpAnswer], both built from the incoming query.
class _LocalResolver {
  _LocalResolver(this.udpAnswer, this.tcpAnswer);
  final Uint8List Function(Uint8List query) udpAnswer;
  final Uint8List Function(Uint8List query) tcpAnswer;
  late RawDatagramSocket udp;
  late ServerSocket tcp;
  var tcpQueries = 0;

  Future<int> start() async {
    tcp = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    udp = await RawDatagramSocket.bind(InternetAddress.loopbackIPv4, tcp.port);
    udp.listen((event) {
      if (event != RawSocketEvent.read) return;
      final d = udp.receive();
      if (d != null) udp.send(udpAnswer(d.data), d.address, d.port);
    });
    tcp.listen((client) {
      final buffer = BytesBuilder();
      client.listen((chunk) {
        buffer.add(chunk);
        final bytes = buffer.toBytes();
        if (bytes.length < 2 ||
            bytes.length < ((bytes[0] << 8) | bytes[1]) + 2) {
          return;
        }
        tcpQueries++;
        final answer = tcpAnswer(Uint8List.sublistView(bytes, 2));
        client
          ..add([answer.length >> 8, answer.length & 0xff, ...answer])
          ..close();
      });
    });
    return tcp.port;
  }

  Future<void> stop() async {
    udp.close();
    await tcp.close();
  }
}

Uint8List _answer(Uint8List query, {required bool truncated, int records = 1}) {
  final q = DnsMessage.parse(query);
  final bytes = FakeResolver.encodeResponse(
    q.id,
    q.questions.single,
    FakeResponse(
      answers: [
        for (var i = 0; i < records; i++)
          rr(q.questions.single.name, RRType.txt, [5, ...'hello'.codeUnits, i]),
      ],
    ),
  );
  if (truncated) bytes[2] |= 0x02;
  return bytes;
}

void main() {
  final query = DnsMessage.buildQuery(
    DnsName.parse('example.test'),
    RRType.txt,
  );

  test('a truncated UDP answer is fetched again over TCP', () async {
    final server = _LocalResolver(
      (q) => _answer(q, truncated: true, records: 0),
      (q) => _answer(q, truncated: false, records: 3),
    );
    final port = await server.start();
    addTearDown(server.stop);
    final answer = await DirectDnsTransport(
      InternetAddress.loopbackIPv4,
      port: port,
    ).send(query);
    expect(DnsMessage.parse(answer).answers, hasLength(3));
    expect(server.tcpQueries, 1);
  });

  group('a hostile TCP server', () {
    // Answers every UDP query as truncated, so the transport turns to TCP,
    // where [serve] handles the connection.
    Future<int> start(void Function(Socket client) serve) async {
      final server = _LocalResolver(
        (q) => _answer(q, truncated: true, records: 0),
        (q) => Uint8List(0),
      );
      final port = await server.start();
      await server.tcp.close();
      final tcp = await ServerSocket.bind(InternetAddress.loopbackIPv4, port);
      tcp.listen(serve);
      addTearDown(() async {
        await server.stop();
        await tcp.close();
      });
      return port;
    }

    test('cannot hold a query open by sending a byte at a time', () async {
      final timers = <Timer>[];
      addTearDown(() {
        for (final t in timers) {
          t.cancel();
        }
      });
      final port = await start((client) {
        client.done.ignore();
        client.listen((_) {}, onError: (_) {});
        // A length of 1000, then one byte every 100 ms: each gap is well
        // within the timeout, the whole answer far beyond it.
        client.add([0x03, 0xe8]);
        timers.add(
          Timer.periodic(const Duration(milliseconds: 100), (t) {
            try {
              client.add([0]);
            } on Object {
              t.cancel();
            }
          }),
        );
      });
      final transport = DirectDnsTransport(
        InternetAddress.loopbackIPv4,
        port: port,
        timeout: const Duration(milliseconds: 500),
      );
      final sw = Stopwatch()..start();
      await expectLater(
        transport.send(query),
        throwsA(isA<DnsTransportException>()),
      );
      expect(sw.elapsed, lessThan(const Duration(seconds: 2)));
    });

    test(
      'resetting the connection is a transport error, not an uncaught one',
      () async {
        // A plain close sends FIN, and the query write still succeeds: on Linux
        // the write then never fails and the test proved nothing. With a zero
        // linger time the close sends RST, so a write that comes after it fails
        // and reports its error on the client's done future.
        final port = await start((client) {
          _setZeroLinger(client);
          client.destroy();
        });
        final transport = DirectDnsTransport(
          InternetAddress.loopbackIPv4,
          port: port,
        );
        for (var i = 0; i < 50; i++) {
          await expectLater(
            transport.send(query),
            throwsA(isA<DnsTransportException>()),
          );
        }
      },
    );
  });

  test('a complete UDP answer needs no TCP', () async {
    final server = _LocalResolver(
      (q) => _answer(q, truncated: false),
      (q) => _answer(q, truncated: false),
    );
    final port = await server.start();
    addTearDown(server.stop);
    final answer = await DirectDnsTransport(
      InternetAddress.loopbackIPv4,
      port: port,
    ).send(query);
    expect(DnsMessage.parse(answer).answers, hasLength(1));
    expect(server.tcpQueries, 0);
  });
}

/// Sets SO_LINGER to {on, 0 s}, so closing [socket] resets the connection.
void _setZeroLinger(Socket socket) {
  final (level, option) = Platform.isLinux
      ? (1, 13) // SOL_SOCKET, SO_LINGER
      : Platform.isMacOS
      ? (0xffff, 0x80)
      : throw UnsupportedError(
          'SO_LINGER constants for ${Platform.operatingSystem}',
        );
  // struct linger { int l_onoff; int l_linger; }
  final linger = ByteData(8)
    ..setInt32(0, 1, Endian.host)
    ..setInt32(4, 0, Endian.host);
  socket.setRawOption(
    RawSocketOption(level, option, linger.buffer.asUint8List()),
  );
}
