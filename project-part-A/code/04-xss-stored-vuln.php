// vulnerabilities/xss_s/source/low.php  (original, excerpt)
$message = trim( $_POST[ 'mtxMessage' ] );
$name    = trim( $_POST[ 'txtName' ] );
$message = stripslashes( $message );
$message = mysqli_real_escape_string( $GLOBALS["___mysqli_ston"], $message );
$name    = mysqli_real_escape_string( $GLOBALS["___mysqli_ston"], $name );
$query  = "INSERT INTO guestbook ( comment, name ) VALUES ( '$message', '$name' );";

// dvwa/includes/dvwaPage.inc.php, dvwaGuestbook()  -- prints rows raw
$guestbook .= "<div id=\"guestbook_comments\">Name: {$name}<br />"
            . "Message: {$comment}<br /></div>\n";
