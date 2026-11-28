<?php
// FIXED  vulnerabilities/authbypass/get_user_data.php
define( 'DVWA_WEB_PAGE_TO_ROOT', '../../' );
require_once DVWA_WEB_PAGE_TO_ROOT . 'dvwa/includes/dvwaPage.inc.php';
require_once DVWA_WEB_PAGE_TO_ROOT . 'vulnerabilities/authbypass/source/authz.php';
dvwaDatabaseConnect();
header( 'Content-Type: application/json' );

if( !authbypass_is_admin() ) {               // same check as the page
	http_response_code( 403 );
	print json_encode( array( 'result' => 'fail', 'error' => 'Access denied' ) );
	exit;
}

$users  = array();
$result = mysqli_query( $GLOBALS[ '___mysqli_ston' ],
	'SELECT user_id, first_name, last_name FROM users' );
while( $row = mysqli_fetch_row( $result ) ) {
	$users[] = array( 'user_id'    => $row[ 0 ],
	                  'first_name' => htmlspecialchars( $row[ 1 ] ),
	                  'surname'    => htmlspecialchars( $row[ 2 ] ) );
}
print json_encode( $users );
exit;
?>
