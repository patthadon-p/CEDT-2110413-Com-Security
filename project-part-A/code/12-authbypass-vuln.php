// vulnerabilities/authbypass/source/low.php  (original): no check at all
//   "Nothing to see here for this vulnerability" -- only the MENU hides
//   the link from non-admins.

// vulnerabilities/authbypass/change_user_details.php  (original, excerpt)
if (dvwaSecurityLevelGet() == "impossible" && dvwaCurrentUser() != "admin") {
	...                                   // role checked on Impossible ONLY
}
$data  = json_decode( file_get_contents('php://input') );
$query = "UPDATE users SET first_name = '" . $data->first_name
       . "', last_name = '" . $data->surname . "' where user_id = " . $data->id;
