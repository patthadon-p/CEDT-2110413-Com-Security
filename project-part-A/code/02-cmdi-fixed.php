<?php
// FIXED  vulnerabilities/exec/source/low.php  (Command Injection)
if( isset( $_POST[ 'Submit' ] ) ) {
	$target = trim( $_POST[ 'ip' ] ?? '' );

	// (1) Allow-list: accept only a syntactically valid IP address.
	//     Anything else (spaces, ; | & $ ` ...) is rejected outright.
	if( filter_var( $target, FILTER_VALIDATE_IP ) === false ) {
		$html .= '<pre>ERROR: You have entered an invalid IP address.</pre>';
		return;
	}

	// (2) Defence in depth: quote the value as ONE argument, so the shell
	//     never interprets it, even if validation were ever loosened.
	$cmd = shell_exec( 'ping -c 4 ' . escapeshellarg( $target ) );

	// (3) Encode the command output before putting it in the page.
	$html .= '<pre>' . htmlspecialchars( (string) $cmd ) . '</pre>';
}
?>
