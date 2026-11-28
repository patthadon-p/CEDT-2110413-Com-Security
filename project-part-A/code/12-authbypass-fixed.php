<?php
// FIXED  vulnerabilities/authbypass/source/low.php  (Authorisation Bypass)
// The page checks the role on the SERVER before rendering anything
// (hiding the menu link from non-admins is not access control).
require_once DVWA_WEB_PAGE_TO_ROOT . 'vulnerabilities/authbypass/source/authz.php';

if( !authbypass_is_admin() ) {
	http_response_code( 403 );
	$page[ 'body' ] .= '<div class="body_padded"><h1>403 Forbidden</h1>'
	                 . '<p>Only administrators may use the user manager.</p></div>';
	dvwaHtmlEcho( $page );
	exit;
}
?>
