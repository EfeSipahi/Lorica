# Log complete HTTP requests (headers + body) for the EFE adapter.
#
# Usage:
#   zeek -r capture.pcap local http_fields.zeek
# Output: http_fields.log (TSV with a #fields header), next to conn.log/http.log.

module HTTPFields;

export {
    redef enum Log::ID += { LOG };

    type Info: record {
        ts: time &log;
        uid: string &log;
        orig_h: addr &log;
        orig_p: port &log;
        resp_h: addr &log;
        resp_p: port &log;
        method: string &log &optional;
        host: string &log &optional;
        uri: string &log &optional;
        version: string &log &optional;
        headers: vector of string &log &optional;
        body: string &log &optional;
    };
}

global headers: table[string] of vector of string;
global bodies: table[string] of string;

event zeek_init()
    {
    Log::create_stream(HTTPFields::LOG, [$columns=Info, $path="http_fields"]);
    }

event http_request(c: connection, method: string, original_URI: string,
                   unescaped_URI: string, version: string)
    {
    headers[c$uid] = vector();
    bodies[c$uid] = "";
    }

event http_header(c: connection, is_orig: bool, name: string, value: string)
    {
    if ( ! is_orig )
        return;
    if ( c$uid !in headers )
        headers[c$uid] = vector();
    headers[c$uid] += fmt("%s: %s", name, value);
    }

event http_entity_data(c: connection, is_orig: bool, length: count, data: string)
    {
    if ( ! is_orig )
        return;
    if ( c$uid !in bodies )
        bodies[c$uid] = "";
    bodies[c$uid] += data;
    }

event http_end_entity(c: connection, is_orig: bool)
    {
    if ( ! is_orig )
        return;
    if ( ! c?$http )
        return;
    local req_headers: vector of string = vector();
    local req_body: string = "";
    if ( c$uid in headers )
        req_headers = headers[c$uid];
    if ( c$uid in bodies )
        req_body = bodies[c$uid];
    Log::write(HTTPFields::LOG, [
        $ts=network_time(),
        $uid=c$uid,
        $orig_h=c$id$orig_h,
        $orig_p=c$id$orig_p,
        $resp_h=c$id$resp_h,
        $resp_p=c$id$resp_p,
        $method=(c$http?$method ? c$http$method : ""),
        $host=(c$http?$host ? c$http$host : ""),
        $uri=(c$http?$uri ? c$http$uri : ""),
        $version=(c$http?$version ? c$http$version : ""),
        $headers=req_headers,
        $body=req_body
    ]);
    delete headers[c$uid];
    delete bodies[c$uid];
    }
