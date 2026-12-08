package lib.jwt

# claims(token, aud) is the payload of a token signed by an issuer of the middleware's
# issuers list and issued for aud; undefined otherwise.
#
# The JWKS URL comes from the middleware configuration only, which the plugin puts in
# input.issuers, never from the token: this function is the one network path policies have.
claims(token, aud) := verify(token, aud)

# verified(token) is claims without the audience check, for tokens whose audience the policy
# checks itself (azp, a list of accepted audiences) or does not care about.
verified(token) := verify(token, token_aud(token))

# decode_verify fails any token carrying aud when the constraints have none, so the check is
# skipped by echoing the token's own audience back.
token_aud(token) := aud if {
	[_, payload, _] := io.jwt.decode(token)
	aud := object.get(payload, "aud", "")
	is_string(aud)
}

token_aud(token) := aud[0] if {
	[_, payload, _] := io.jwt.decode(token)
	aud := payload.aud
	is_array(aud)
}

verify(token, aud) := payload if {
	[_, unverified, _] := io.jwt.decode(token)
	jwks_uri := input.issuers[unverified.iss]
	response := http.send({
		"method": "GET",
		"url": jwks_uri,
		"force_cache": true,
		"force_cache_duration_seconds": 3600,
		"raise_error": false,
	})
	response.status_code == 200
	[valid, _, payload] := io.jwt.decode_verify(token, {
		"cert": response.raw_body,
		"iss": unverified.iss,
		"aud": aud,
	})
	valid
}
