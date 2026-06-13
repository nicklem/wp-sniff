<?php
// This comment mentions eval and base64_decode and @author but uses neither.
$email = 'someone@example.com';
$note = 'the string contains eval( and base64_decode( as text only';
function ok() {
	return 1;
}
