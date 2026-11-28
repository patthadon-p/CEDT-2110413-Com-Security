<?php
// FIXED  vulnerabilities/authbypass/change_user_details.php
// The API checks the role itself -- every endpoint must, because an
// attacker can call it directly without ever loading the page.
define( 'DVWA_WEB_PAGE_TO_ROOT', '../../' );
require_once DVWA_WEB_PAGE_TO_ROOT . 'dvwa/includes/dvwaPage.inc.php';
require_once DVWA_WEB_PAGE_TO_ROOT . 'vulnerabilities/authbypass/source/authz.php';
dvwaDatabaseConnect();
header( 'Content-Type: application/json' );

function fail( $code, $msg ) {
	http_response_code( $code );
	print json_encode( array( 'result' => 'fail', 'error' => $msg ) );
	exit;
}

if( !authbypass_is_admin() )                 fail( 403, 'Access denied' );
if( $_SERVER[ 'REQUEST_METHOD' ] != 'POST' ) fail( 405, 'Only POST requests are accepted' );

$data = json_decode( file_get_contents( 'php://input' ) );
if( !is_object( $data ) || !isset( $data->id, $data->first_name, $data->surname )
    || !ctype_digit( (string) $data->id ) ) {
	fail( 400, 'Invalid format' );
}

// Prepared UPDATE (the original also had SQL injection in every field).
$id   = (int) $data->id;
$stmt = mysqli_prepare( $GLOBALS[ '___mysqli_ston' ],
	'UPDATE users SET first_name = ?, last_name = ? WHERE user_id = ?' );
mysqli_stmt_bind_param( $stmt, 'ssi', $data->first_name, $data->surname, $id );
mysqli_stmt_execute( $stmt );

print json_encode( array( 'result' => 'ok' ) );
exit;
?>
