<?php
// FIXED  vulnerabilities/csrf/source/low.php  (Cross-Site Request Forgery)

// (1) A secret, unpredictable token tied to this user's session.
if( empty( $_SESSION[ 'csrf_token' ] ) ) {
	$_SESSION[ 'csrf_token' ] = bin2hex( random_bytes( 32 ) );
}

if( isset( $_REQUEST[ 'Change' ] ) ) {
	// (2) State changes only by POST, never by a clickable GET link ...
	// (3) ... and only with the token, which another site cannot read.
	if( $_SERVER[ 'REQUEST_METHOD' ] !== 'POST'
	    || !hash_equals( $_SESSION[ 'csrf_token' ], $_POST[ 'user_token' ] ?? '' ) ) {
		$html .= '<pre>Request rejected: missing or invalid anti-CSRF token.</pre>';
		return;
	}
	$current   = $_POST[ 'password_current' ] ?? '';
	$pass_new  = $_POST[ 'password_new' ]     ?? '';
	$pass_conf = $_POST[ 'password_conf' ]    ?? '';
	$user      = dvwaCurrentUser();
	$db        = $GLOBALS[ '___mysqli_ston' ];

	// (4) Re-authenticate: a forged request does not know the current password.
	$stmt = mysqli_prepare( $db, 'SELECT password FROM users WHERE user = ? LIMIT 1' );
	mysqli_stmt_bind_param( $stmt, 's', $user );
	mysqli_stmt_execute( $stmt );
	mysqli_stmt_bind_result( $stmt, $hash );
	mysqli_stmt_fetch( $stmt );
	mysqli_stmt_close( $stmt );

	if( !is_string( $hash ) || !hash_equals( $hash, md5( $current ) ) ) {
		$html .= '<pre>Current password is incorrect.</pre>';
		return;
	}
	if( $pass_new !== $pass_conf ) {
		$html .= '<pre>Passwords did not match.</pre>';
		return;
	}
	$new  = md5( $pass_new );
	$stmt = mysqli_prepare( $db, 'UPDATE users SET password = ? WHERE user = ?' );
	mysqli_stmt_bind_param( $stmt, 'ss', $new, $user );
	mysqli_stmt_execute( $stmt );

	$_SESSION[ 'csrf_token' ] = bin2hex( random_bytes( 32 ) );   // rotate
	$html .= '<pre>Password Changed.</pre>';
}
?>
