<?php
// FIXED  vulnerabilities/xss_r/source/low.php  (Reflected XSS)
// (the old "X-XSS-Protection: 0" header, which switched browser
//  protection off, is removed)

if( array_key_exists( 'name', $_GET ) && $_GET[ 'name' ] != NULL ) {
	// Output encoding for an HTML context: < > & " ' become entities,
	// so the browser shows the input as text instead of running it.
	$name = htmlspecialchars( $_GET[ 'name' ], ENT_QUOTES | ENT_HTML5, 'UTF-8' );
	$html .= '<pre>Hello ' . $name . '</pre>';
}
?>
