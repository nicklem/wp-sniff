<?php
$x = eval( $code );
$y = base64_decode( $blob );
$z = @file_get_contents( $p );
// TODO: fix this           FIXME later   HACK around it
global $wpdb;
$wpdb->query( "SELECT * FROM {$table} WHERE id = $id" );
