<?php
// FIXED  vulnerabilities/captcha/source/low.php  (Insecure CAPTCHA)
// Idea: the server REMEMBERS that the CAPTCHA was solved (in the session)
// instead of trusting a "step=2" value that the client can simply send.

if( isset( $_POST[ 'Change' ] ) && ( $_POST[ 'step' ] == '1' ) ) {
	$hide_form = true;
	$pass_new  = $_POST[ 'password_new' ]  ?? '';
	$pass_conf = $_POST[ 'password_conf' ] ?? '';

	$resp = recaptcha_check_answer( $_DVWA[ 'recaptcha_private_key' ],
	                                $_POST[ 'g-recaptcha-response' ] ?? '' );
	if( !$resp ) {
		$html     .= '<pre><br />The CAPTCHA was incorrect. Please try again.</pre>';
		$hide_form = false;
		return;
	}
	if( $pass_new !== $pass_conf ) {
		$html     .= '<pre>Both passwords must match.</pre>';
		$hide_form = false;
		return;
	}
	// Remember on the SERVER: CAPTCHA passed, and for which password.
	$_SESSION[ 'captcha_passed' ] = time();
	$_SESSION[ 'captcha_pass' ]   = md5( $pass_new );
	$html .= '<pre><br />You passed the CAPTCHA! Click the button to confirm your changes.</pre>
		<form action="#" method="POST">
			<input type="hidden" name="step" value="2" />
			<input type="submit" name="Change" value="Change" />
		</form>';
}

if( isset( $_POST[ 'Change' ] ) && ( $_POST[ 'step' ] == '2' ) ) {
	$hide_form = true;
	$passed    = $_SESSION[ 'captcha_passed' ] ?? 0;

	// Only continue if THIS session solved the CAPTCHA in the last 5 min.
	if( time() - $passed > 300 || empty( $_SESSION[ 'captcha_pass' ] ) ) {
		$html     .= '<pre>Please complete the CAPTCHA first.</pre>';
		$hide_form = false;
		return;
	}
	$pass_new = $_SESSION[ 'captcha_pass' ];   // from the session, not the POST
	unset( $_SESSION[ 'captcha_passed' ], $_SESSION[ 'captcha_pass' ] );  // one use

	$user = dvwaCurrentUser();
	$stmt = mysqli_prepare( $GLOBALS[ '___mysqli_ston' ],
		'UPDATE users SET password = ? WHERE user = ?' );
	mysqli_stmt_bind_param( $stmt, 'ss', $pass_new, $user );
	mysqli_stmt_execute( $stmt );
	$html .= '<pre>Password Changed.</pre>';
}
?>
