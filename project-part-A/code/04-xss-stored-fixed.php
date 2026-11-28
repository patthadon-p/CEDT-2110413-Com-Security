<?php
// FIXED  vulnerabilities/xss_s/source/low.php  (Stored XSS)
if( isset( $_POST[ 'btnSign' ] ) ) {
	$message = trim( $_POST[ 'mtxMessage' ] ?? '' );
	$name    = trim( $_POST[ 'txtName' ]    ?? '' );

	// (1) Validate on the server (the form's maxlength is only a hint).
	if( $name === '' || $message === ''
	    || mb_strlen( $name ) > 10 || mb_strlen( $message ) > 50 ) {
		$html .= '<pre>Name (max 10) and message (max 50) are required.</pre>';
		return;
	}

	// (2) Encode for HTML. DVWA's shared guestbook renderer prints rows
	//     as raw HTML, so the entry is stored already encoded. (In a
	//     normal app: store raw text, encode when printing.)
	$message = htmlspecialchars( $message, ENT_QUOTES | ENT_HTML5, 'UTF-8' );
	$name    = htmlspecialchars( $name,    ENT_QUOTES | ENT_HTML5, 'UTF-8' );

	// (3) Prepared INSERT instead of string-built SQL.
	$stmt = mysqli_prepare( $GLOBALS[ '___mysqli_ston' ],
		'INSERT INTO guestbook ( comment, name ) VALUES ( ?, ? )' );
	mysqli_stmt_bind_param( $stmt, 'ss', $message, $name );
	mysqli_stmt_execute( $stmt );
	mysqli_stmt_close( $stmt );
}
?>
