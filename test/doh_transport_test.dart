import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tlsa_resolver/src/wire/message.dart';
import 'package:tlsa_resolver/tlsa_resolver.dart';

import 'support/fake_dns.dart';

void main() {
  late HttpServer server;
  late Future<void> Function(HttpRequest) handler;
  final requests = <HttpRequest>[];

  setUp(() async {
    requests.clear();
    server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    server.listen((request) {
      requests.add(request);
      handler(request);
    });
  });
  tearDown(() => server.close(force: true));

  DohTransport transport({Duration timeout = const Duration(seconds: 5)}) =>
      DohTransport(
        Uri.http('127.0.0.1:${server.port}', '/dns-query'),
        timeout: timeout,
      );

  Future<void> answer(
    HttpRequest request, {
    int status = 200,
    String type = 'application/dns-message',
    List<int>? body,
  }) async {
    final query = Uint8List.fromList(
      await request.fold<List<int>>([], (a, b) => a..addAll(b)),
    );
    final q = DnsMessage.parse(query);
    request.response
      ..statusCode = status
      ..headers.contentType = ContentType.parse(type)
      ..add(
        body ??
            FakeResolver.encodeResponse(
              q.id,
              q.questions.single,
              FakeResponse(),
            ),
      );
    await request.response.close();
  }

  final query = DnsMessage.buildQuery(
    DnsName.parse('example.test'),
    RRType.tlsa,
  );

  test(
    'posts the query as application/dns-message and returns the answer',
    () async {
      handler = (r) => answer(r);
      final t = transport();
      addTearDown(t.close);
      final reply = DnsMessage.parse(await t.send(query));
      expect(reply.id, DnsMessage.queryId(query));
      expect(requests.single.method, 'POST');
      expect(
        requests.single.headers.contentType?.mimeType,
        'application/dns-message',
      );
      expect(
        requests.single.headers.value('accept'),
        'application/dns-message',
      );
    },
  );

  test('reuses one connection for several queries', () async {
    handler = (r) => answer(r);
    final t = transport();
    addTearDown(t.close);
    for (var i = 0; i < 3; i++) {
      await t.send(query);
    }
    expect(requests, hasLength(3));
    expect(
      requests.map((r) => r.connectionInfo!.remotePort).toSet(),
      hasLength(1),
    );
  });

  test('an HTTP error is a transport error', () async {
    handler = (r) => answer(r, status: 503);
    expect(
      transport().send(query),
      throwsA(
        isA<DnsTransportException>().having(
          (e) => e.message,
          'message',
          contains('HTTP 503'),
        ),
      ),
    );
  });

  test('a body of another type is a transport error', () async {
    handler = (r) => answer(
      r,
      type: 'text/html',
      body: '<html>captive portal</html>'.codeUnits,
    );
    expect(
      transport().send(query),
      throwsA(
        isA<DnsTransportException>().having(
          (e) => e.message,
          'message',
          contains('text/html'),
        ),
      ),
    );
  });

  test('an oversized body is refused', () async {
    handler = (r) => answer(r, body: Uint8List(70000));
    expect(
      transport().send(query),
      throwsA(
        isA<DnsTransportException>().having(
          (e) => e.message,
          'message',
          contains('over 65535'),
        ),
      ),
    );
  });

  test('a server that never answers runs into the timeout', () async {
    handler = (r) async {}; // never responds
    expect(
      transport(timeout: const Duration(milliseconds: 200)).send(query),
      throwsA(
        isA<DnsTransportException>().having(
          (e) => e.message,
          'message',
          contains('No DoH answer'),
        ),
      ),
    );
  });

  test('a redirect is not followed', () async {
    handler = (r) async {
      r.response.headers.set('location', '/elsewhere');
      await answer(r, status: 303);
    };
    final t = transport();
    addTearDown(t.close);
    await expectLater(
      t.send(query),
      throwsA(
        isA<DnsTransportException>().having(
          (e) => e.message,
          'message',
          contains('HTTP 303'),
        ),
      ),
    );
    expect(requests.map((r) => r.uri.path), ['/dns-query']);
  });

  // A server that keeps sending must be cut off, not only given up on.
  for (final (what, status, type) in [
    ('an error page', 503, 'text/html'),
    ('a body of another type', 200, 'text/html'),
    ('a redirect', 303, 'text/html'),
    ('an answer sent a byte at a time', 200, 'application/dns-message'),
  ]) {
    test('the connection is closed on $what that never ends', () async {
      final closed = Completer<void>();
      final raw = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(raw.close);
      raw.listen((socket) {
        Timer? timer;
        void end([Object? _]) {
          timer?.cancel();
          socket.destroy();
          if (!closed.isCompleted) closed.complete();
        }

        socket.done.then(end, onError: end);
        socket.listen(
          (_) {
            if (timer != null) return;
            socket.write(
              'HTTP/1.1 $status X\r\nContent-Type: $type\r\n'
              'Location: /elsewhere\r\nContent-Length: 60000\r\n\r\n',
            );
            timer = Timer.periodic(
              const Duration(milliseconds: 20),
              (_) => socket.add([0]),
            );
          },
          onError: end,
          onDone: end,
        );
      });
      final t = DohTransport(
        Uri.http('127.0.0.1:${raw.port}', '/dns-query'),
        timeout: const Duration(milliseconds: 300),
      );
      addTearDown(t.close);
      await expectLater(t.send(query), throwsA(isA<DnsTransportException>()));
      await closed.future.timeout(const Duration(seconds: 5));
    });
  }

  test('an unreachable server is a transport error', () async {
    final t = transport();
    await server.close(force: true);
    addTearDown(t.close);
    await expectLater(
      t.send(query),
      throwsA(
        isA<DnsTransportException>().having(
          (e) => e.message,
          'message',
          contains('DoH connection to 127.0.0.1 failed'),
        ),
      ),
    );
  });

  test(
    'a server that hangs up without an answer is a transport error',
    () async {
      final raw = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(raw.close);
      raw.listen((socket) => socket.listen((_) => socket.destroy()));
      final t = DohTransport(Uri.http('127.0.0.1:${raw.port}', '/dns-query'));
      addTearDown(t.close);
      await expectLater(
        t.send(query),
        throwsA(
          isA<DnsTransportException>().having(
            (e) => e.message,
            'message',
            contains('DoH request to 127.0.0.1 failed'),
          ),
        ),
      );
    },
  );

  test('a failed TLS handshake is a transport error', () async {
    // The server speaks plain HTTP.
    final t = DohTransport(Uri.https('127.0.0.1:${server.port}', '/dns-query'));
    addTearDown(t.close);
    await expectLater(
      t.send(query),
      throwsA(
        isA<DnsTransportException>().having(
          (e) => e.message,
          'message',
          contains('TLS handshake with 127.0.0.1 failed'),
        ),
      ),
    );
  });

  test('the named servers are asked over HTTPS', () {
    expect(
      '${DohTransport.cloudflare().endpoint}',
      'https://cloudflare-dns.com/dns-query',
    );
    expect('${DohTransport.google().endpoint}', 'https://dns.google/dns-query');
  });

  test('works from a background validator', () async {
    handler = (r) => answer(r);
    final resolver = TlsaResolver.inBackground(transport: transport());
    addTearDown(resolver.close);
    // The fake answer is unsigned and the root is real: not secure, but it
    // proves the transport made the trip to the isolate and back.
    final result = await resolver.lookupName(
      DnsName.parse('_443._tcp.example.test'),
    );
    expect(result.status, isNot(SecurityStatus.secure));
    expect(requests, isNotEmpty);
  });
}
