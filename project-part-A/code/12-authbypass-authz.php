<?php
// NEW  vulnerabilities/authbypass/source/authz.php
// ONE server-side authorisation check, shared by the page and its APIs.
// The role comes from the database, never from the request.
function authbypass_is_admin() {
	$user = dvwaCurrentUser();
	$stmt = mysqli_prepare( $GLOBALS[ '___mysqli_ston' ],
		'SELECT role FROM users WHERE user = ? LIMIT 1' );
	mysqli_stmt_bind_param( $stmt, 's', $user );
	mysqli_stmt_execute( $stmt );
	mysqli_stmt_bind_result( $stmt, $role );
	$found = mysqli_stmt_fetch( $stmt );
	mysqli_stmt_close( $stmt );
	return $found && $role === 'admin';
}
?>
