<?php
// FIXED  vulnerabilities/fi/source/low.php  (File Inclusion)
// Allow-list: the user picks one of these names; no path from the
// request ever reaches include().
$pages = array(
	'include.php' => 'include.php',
	'file1.php'   => 'file1.php',
	'file2.php'   => 'file2.php',
	'file3.php'   => 'file3.php',
);
$requested = $_GET[ 'page' ] ?? 'include.php';

if( isset( $pages[ $requested ] ) ) {
	$file = $pages[ $requested ];     // a value WE wrote, not the input
}
else {
	http_response_code( 404 );
	$page[ 'body' ] .= '<div class="body_padded"><h1>File Inclusion</h1>'
	                 . '<pre>ERROR: File not found!</pre></div>';
	dvwaHtmlEcho( $page );
	exit;
}
?>
