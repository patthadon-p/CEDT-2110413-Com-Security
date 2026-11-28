<?php
// FIXED  vulnerabilities/sqli/source/low.php  (SQL Injection)
if( isset( $_REQUEST[ 'Submit' ] ) ) {
	$id = $_REQUEST[ 'id' ];

	// (1) Validate: a user ID is a positive whole number and nothing else.
	if( !ctype_digit( (string) $id ) ) {
		$html .= '<pre>Invalid user ID.</pre>';
		return;
	}
	$id = (int) $id;

	// (2) Prepared statement: the query text is fixed; the ID is sent
	//     separately as data, so it can never change the SQL.
	$stmt = mysqli_prepare( $GLOBALS[ '___mysqli_ston' ],
		'SELECT first_name, last_name FROM users WHERE user_id = ? LIMIT 1' );
	mysqli_stmt_bind_param( $stmt, 'i', $id );
	mysqli_stmt_execute( $stmt );
	mysqli_stmt_bind_result( $stmt, $first, $last );

	// (3) Encode on output, so stored data cannot inject HTML either.
	while( mysqli_stmt_fetch( $stmt ) ) {
		$html .= '<pre>ID: ' . $id
		       . '<br />First name: ' . htmlspecialchars( $first )
		       . '<br />Surname: '    . htmlspecialchars( $last ) . '</pre>';
	}
	mysqli_stmt_close( $stmt );
}
?>
