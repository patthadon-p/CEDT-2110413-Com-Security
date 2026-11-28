<?php
// FIXED  vulnerabilities/upload/source/low.php  (Unrestricted File Upload)
if( isset( $_POST[ 'Upload' ] ) ) {
	$f       = $_FILES[ 'uploaded' ] ?? null;
	$types   = array( 'jpg' => 'image/jpeg', 'jpeg' => 'image/jpeg',
	                  'png' => 'image/png' );
	$ext     = strtolower( pathinfo( $f[ 'name' ] ?? '', PATHINFO_EXTENSION ) );
	$info    = ( $f && $f[ 'error' ] === UPLOAD_ERR_OK )
	           ? @getimagesize( $f[ 'tmp_name' ] ) : false;

	// (1) extension allow-list  (2) size limit  (3) the bytes really are
	//     that image type -- the client's Content-Type is NOT trusted.
	if( !isset( $types[ $ext ] ) || $f[ 'size' ] > 100000
	    || $info === false || $info[ 'mime' ] !== $types[ $ext ] ) {
		$html .= '<pre>Your image was not uploaded. '
		       . 'Only JPEG/PNG images under 100 KB are accepted.</pre>';
		return;
	}

	// (4) Re-encode the picture: only pixel data survives, so anything
	//     hidden inside the file (e.g. PHP code) is thrown away.
	$png = ( $info[ 'mime' ] === 'image/png' );
	$img = $png ? imagecreatefrompng( $f[ 'tmp_name' ] )
	            : imagecreatefromjpeg( $f[ 'tmp_name' ] );

	// (5) The server chooses a random name and the extension, so the
	//     uploader cannot pick "shell.php" or overwrite existing files.
	$name   = bin2hex( random_bytes( 16 ) ) . ( $png ? '.png' : '.jpg' );
	$target = DVWA_WEB_PAGE_TO_ROOT . 'hackable/uploads/' . $name;
	$ok     = $png ? imagepng( $img, $target ) : imagejpeg( $img, $target, 90 );

	$html .= $ok ? "<pre>{$name} successfully uploaded!</pre>"
	             : '<pre>Your image was not uploaded.</pre>';
}
?>
