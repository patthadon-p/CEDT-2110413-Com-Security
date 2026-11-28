// vulnerabilities/sqli/source/low.php  (original, excerpt)
$id = $_REQUEST[ 'id' ];
$query  = "SELECT first_name, last_name FROM users WHERE user_id = '$id';";
$result = mysqli_query($GLOBALS["___mysqli_ston"],  $query ) or die( ... );
while( $row = mysqli_fetch_assoc( $result ) ) {
	$first = $row["first_name"];
	$last  = $row["last_name"];
	$html .= "<pre>ID: {$id}<br />First name: {$first}<br />Surname: {$last}</pre>";
}
