// vulnerabilities/captcha/source/low.php  (original, excerpt)
if( isset( $_POST[ 'Change' ] ) && ( $_POST[ 'step' ] == '1' ) ) {
	$resp = recaptcha_check_answer( ... );      // CAPTCHA checked here ...
	// ... then a form with hidden step=2 + the new password is sent back
}
if( isset( $_POST[ 'Change' ] ) && ( $_POST[ 'step' ] == '2' ) ) {
	$pass_new  = $_POST[ 'password_new' ];   // ... but NOT here:
	$pass_conf = $_POST[ 'password_conf' ];  // step 2 trusts the client
	if( $pass_new == $pass_conf ) {
		$pass_new = md5( ... $pass_new );
		$insert = "UPDATE `users` SET password = '$pass_new' WHERE user = '"
		        . dvwaCurrentUser() . "';";
		...
		$html .= "<pre>Password Changed.</pre>";
	}
}
