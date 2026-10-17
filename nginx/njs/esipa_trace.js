// nginx/njs/esipa_trace.js -- clear-text capture inside nginx (plan §2.3), P1/P2 only.
//
//   stream { js_import esipa from ".../esipa_trace.js"; js_var $esipa_trace_file "..."; ... }
//   server { ...; js_filter esipa.trace; ... }
//
// One JSON line per event, appended synchronously to $esipa_trace_file, with the
// Python bench's vocabulary so tools/nginx_trace_to_proxy.py can replay it into a
// genuine logs/proxy_*/ run folder (ipae-xplorer reads it unchanged):
//   connection, client_hello | sni_fallback, mitm_start, mitm_client_handshake,
//   connect, mitm_upstream_handshake, plaintext (hex, upper case), mitm_socket_closed.
// Envelope: timestamp (ISO, ms), level, component, event, connection, run_id.
// Non-goals: no HTTP parsing (the converter's HttpTracer does it), no rotation,
// no async I/O (js_filter is synchronous by contract). Chunks are <= proxy_buffer_size.

const fs = require('fs');

const RUN_ID = Date.now().toString(16).slice(-8);

function emit(s, component, level, event, fields) {
    const rec = Object.assign({
        timestamp: new Date().toISOString(),
        level: level,
        component: component,
        event: event,
        connection: Number(s.variables.connection),
        run_id: RUN_ID,
    }, fields);
    const path = s.variables.esipa_trace_file;
    if (!path) {
        s.warn('esipa_trace: $esipa_trace_file is not set (js_var), dropping ' + event);
        return;
    }
    try {
        fs.appendFileSync(path, JSON.stringify(rec) + '\n');
    } catch (e) {
        s.warn('esipa_trace: cannot append to ' + path + ': ' + e);
    }
}

function trace(s) {
    let started = false;

    function start() {
        if (started) {
            return;
        }
        started = true;
        const sni = s.variables.ssl_server_name || '';
        const target = s.variables.upstream_addr || '';
        emit(s, 'PROXY', 'INFO', 'connection', {addr: s.remoteAddress + ':' + s.variables.remote_port});
        if (sni) {
            emit(s, 'TLS', 'INFO', 'client_hello', {sni: sni});
        } else {
            emit(s, 'TLS', 'WARNING', 'sni_fallback', {target: target});
        }
        emit(s, 'TLS', 'INFO', 'mitm_start', {sni: sni || undefined, target: target, cert_mode: 'static'});
        emit(s, 'TLS', 'INFO', 'mitm_client_handshake', {
            result: 'success',
            tls_version: s.variables.ssl_protocol,
            cipher: s.variables.ssl_cipher,
            session_reused: s.variables.ssl_session_reused === 'r',
        });
        emit(s, 'PROXY', 'INFO', 'connect', {target: target, mode: 'direct'});
        const upstreamTls = s.variables.esipa_upstream_tls === 'on';
        emit(s, 'TLS', 'INFO', 'mitm_upstream_handshake',
             upstreamTls ? {result: 'success'} : {result: 'success', mode: 'plain'});
    }

    function relay(direction) {
        return function (data, flags) {
            start();
            if (data.length) {
                emit(s, 'TLS', 'DEBUG', 'plaintext', {
                    direction: direction,
                    length: data.length,
                    bytes: data.length,
                    proto: 'plaintext',
                    hex: data.toString('hex').toUpperCase(),
                });
            }
            if (flags.last) {
                emit(s, 'TLS', 'INFO', 'mitm_socket_closed', {direction: direction});
            }
            s.send(data, flags);
        };
    }

    s.on('upstream', relay('IPAe_TO_EIM'));      // Buffer variants: client -> eIM
    s.on('downstream', relay('EIM_TO_IPAe'));    //                  eIM -> client
}

export default {trace};
