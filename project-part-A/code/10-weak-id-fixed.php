<?php
// FIXED  vulnerabilities/weak_id/source/low.php  (Weak Session IDs)
$html = "";

if( $_SERVER[ 'REQUEST_METHOD' ] == 'POST' ) {
	// 32 bytes (256 bits) from the OS's cryptographically secure random
	// generator: no pattern, no counter, impossible to guess the next one.
	$cookie_value = bin2hex( random_bytes( 32 ) );

	setcookie( 'dvwaSession', $cookie_value, array(
		'path'     => '/vulnerabilities/weak_id/',
		'secure'   => !empty( $_SERVER[ 'HTTPS' ] ), // HTTPS-only when served over TLS
		'httponly' => true,                          // not readable by JavaScript
		'samesite' => 'Strict',                      // not sent on cross-site requests
	) );
}
?>
