<?php
// FIXED  vulnerabilities/brute/source/low.php  (Brute Force -> mitigation)
if( isset( $_GET[ 'Login' ] ) ) {
	$user = $_GET[ 'username' ] ?? '';
	$pass = $_GET[ 'password' ] ?? '';
	$db   = $GLOBALS[ '___mysqli_ston' ];

	$MAX_FAILS = 3;          // failed attempts allowed ...
	$LOCK_SECS = 15 * 60;    // ... before a 15-minute lock-out

	// Look the account up with a prepared statement (also closes the
	// SQL injection that the original query had in "username").
	$stmt = mysqli_prepare( $db, 'SELECT password, avatar, failed_login,
		UNIX_TIMESTAMP( last_login ) FROM users WHERE user = ? LIMIT 1' );
	mysqli_stmt_bind_param( $stmt, 's', $user );
	mysqli_stmt_execute( $stmt );
	mysqli_stmt_bind_result( $stmt, $hash, $avatar, $fails, $last );
	$found = mysqli_stmt_fetch( $stmt );
	mysqli_stmt_close( $stmt );

	$locked = $found && $fails >= $MAX_FAILS && ( time() - $last ) < $LOCK_SECS;
	if( $found && $fails >= $MAX_FAILS && !$locked ) {
		$fails = 0;                            // lock-out has expired
	}

	if( $locked ) {
		// Same answer whether the password is right or wrong, so the
		// attacker learns nothing while the account is locked.
		$html .= '<pre><br />Too many failed attempts. '
		       . 'This account is locked for 15 minutes.</pre>';
	}
	elseif( $found && hash_equals( $hash, md5( $pass ) ) ) {
		$stmt = mysqli_prepare( $db, 'UPDATE users SET failed_login = 0,
			last_login = NOW() WHERE user = ?' );
		mysqli_stmt_bind_param( $stmt, 's', $user );
		mysqli_stmt_execute( $stmt );
		$html .= '<p>Welcome to the password protected area '
		       . htmlspecialchars( $user ) . '</p>'
		       . '<img src="' . htmlspecialchars( $avatar ) . '" />';
	}
	else {
		if( $found ) {                         // count the failure
			$fails++;
			$stmt = mysqli_prepare( $db, 'UPDATE users SET failed_login = ?,
				last_login = NOW() WHERE user = ?' );
			mysqli_stmt_bind_param( $stmt, 'is', $fails, $user );
			mysqli_stmt_execute( $stmt );
		}
		sleep( 2 );                            // slow every wrong guess
		$html .= '<pre><br />Username and/or password incorrect.</pre>';
	}
}
?>
