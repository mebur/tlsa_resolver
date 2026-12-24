import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'transport.dart';

/// Sends queries to a DNS-over-HTTPS resolver (RFC 8484), as POST requests
/// with an `application/dns-message` body.
///
/// Useful where the local network's resolver strips DNSSEC records (every
/// signed name then comes back bogus) or should not see the queries. The
/// answers are still validated locally; the DoH server is not trusted.
///
/// The server must accept HTTP/1.1, which is all `dart:io` speaks. Most do
/// (Cloudflare, Google); Quad9's DoH service requires HTTP/2 and resets the
/// connection.
///
/// One HTTP client, and with it one HTTPS connection, is reused for all
/// queries. It is created on first use in each isolate, so the transport
/// can be passed to a background validator.
class DohTransport implements DnsTransport {
  DohTransport(
    this.endpoint, {
    this.timeout = const Duration(seconds: 5),
    this.createClient = _defaultClient,
  });

  /// Cloudflare (https://cloudflare-dns.com/dns-query).
  DohTransport.cloudflare({Duration timeout = const Duration(seconds: 5)})
    : this(Uri.https('cloudflare-dns.com', '/dns-query'), timeout: timeout);

  /// Google Public DNS (https://dns.google/dns-query).
  DohTransport.google({Duration timeout = const Duration(seconds: 5)})
    : this(Uri.https('dns.google', '/dns-query'), timeout: timeout);

  final Uri endpoint;

  /// Longest one query may take, including connecting.
  final Duration timeout;

  /// Builds the HTTP client, for instance to set a proxy. It runs in the
  /// isolate that sends the queries.
  final HttpClient Function() createClient;

  /// DNS messages over TCP are at most 64 KiB; anything longer is not one.
  static const _maxResponseBytes = 65535;
  static const _mediaType = 'application/dns-message';

  // Per isolate: an HttpClient cannot be sent between isolates.
  static final _clients = Expando<HttpClient>();

  static HttpClient _defaultClient() => HttpClient();

  HttpClient get _client =>
      _clients[this] ??= createClient()..connectionTimeout = timeout;

  @override
  Future<Uint8List> send(Uint8List query) async {
    final exchange = _Exchange();
    try {
      return await _send(query, exchange).timeout(timeout);
    } on TimeoutException {
      exchange.abort();
      throw DnsTransportException(
        'No DoH answer from ${endpoint.host} within ${timeout.inSeconds} s',
      );
    } on SocketException catch (e) {
      throw DnsTransportException(
        'DoH connection to ${endpoint.host} failed: ${e.message}',
      );
    } on HttpException catch (e) {
      throw DnsTransportException(
        'DoH request to ${endpoint.host} failed: ${e.message}',
      );
    } on HandshakeException catch (e) {
      throw DnsTransportException(
        'TLS handshake with ${endpoint.host} failed: ${e.message}',
      );
    }
  }

  Future<Uint8List> _send(Uint8List query, _Exchange exchange) async {
    final request = await _client.postUrl(endpoint);
    exchange.opened(request);
    // A redirected POST would lose the query, and dart:io would read all of
    // the redirect's body first.
    request.followRedirects = false;
    request.headers
      ..contentType = ContentType.parse(_mediaType)
      ..set(HttpHeaders.acceptHeader, _mediaType);
    request.contentLength = query.length;
    request.add(query);
    final response = await request.close();
    if (response.statusCode != HttpStatus.ok) {
      exchange.discard(response);
      throw DnsTransportException(
        'DoH server ${endpoint.host} answered HTTP ${response.statusCode}',
      );
    }
    if (response.headers.contentType?.mimeType != _mediaType) {
      exchange.discard(response);
      throw DnsTransportException(
        'DoH server ${endpoint.host} answered ${response.headers.contentType} instead of $_mediaType',
      );
    }
    final body = await exchange.read(response, _maxResponseBytes);
    if (body == null) {
      throw DnsTransportException(
        'DoH answer from ${endpoint.host} is over $_maxResponseBytes bytes',
      );
    }
    return body;
  }

  /// Closes this isolate's HTTP client and its connection. The next query
  /// opens a new one.
  void close() {
    _clients[this]?.close(force: true);
    _clients[this] = null;
  }
}

/// One request and its response, so that a timeout can end them. Without
/// that, a server could go on sending after the query was given up.
class _Exchange {
  HttpClientRequest? _request;
  StreamSubscription<List<int>>? _body;
  bool _aborted = false;

  void opened(HttpClientRequest request) {
    _request = request;
    if (_aborted) request.abort();
  }

  /// Closes the connection, whatever the exchange is waiting for.
  void abort() {
    _aborted = true;
    _request?.abort(); // Does nothing once the response has started.
    _body?.cancel().ignore();
  }

  /// Closes the connection without reading the body of [response].
  void discard(HttpClientResponse response) =>
      response.listen(null, onError: (_) {}).cancel().ignore();

  /// The body of [response], or null if it is over [limit] bytes. Never
  /// completes after [abort].
  Future<Uint8List?> read(HttpClientResponse response, int limit) {
    final result = Completer<Uint8List?>();
    final bytes = BytesBuilder(copy: false);
    final body = _body = response.listen(null, cancelOnError: true);
    body
      ..onData((chunk) {
        bytes.add(chunk);
        if (bytes.length <= limit) return;
        body.cancel().ignore();
        result.complete(null);
      })
      ..onError(result.completeError)
      ..onDone(() => result.complete(bytes.takeBytes()));
    if (_aborted) abort();
    return result.future;
  }
}
