// vulnerabilities/csrf/source/low.php  (original, excerpt)
if( isset( $_GET[ 'Change' ] ) ) {
	$pass_new  = $_GET[ 'password_new' ];
	$pass_conf = $_GET[ 'password_conf' ];
	if( $pass_new == $pass_conf ) {
		$pass_new = md5( mysqli_real_escape_string( ..., $pass_new ) );
		$insert = "UPDATE `users` SET password = '$pass_new' WHERE user = '"
		        . dvwaCurrentUser() . "';";
		$result = mysqli_query( $GLOBALS["___mysqli_ston"], $insert ) or die( ... );
		$html .= "<pre>Password Changed.</pre>";
	}
}
// index.php: <form action="#" method="GET"> -- no token, no current password
