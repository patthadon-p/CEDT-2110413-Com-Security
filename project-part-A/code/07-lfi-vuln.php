// vulnerabilities/fi/source/low.php  (original)
$file = $_GET[ 'page' ];

// vulnerabilities/fi/index.php
if( isset( $file ) )
	include( $file );
