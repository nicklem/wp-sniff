<?php
namespace WordPressSniff\Report;

/**
 * Converts ACF field group data into a PII-safe structure report.
 *
 * EMITS ONLY: group title, field count, unique sorted field types, post_types list.
 * NEVER EMITS: field labels, default_value, value, or any field content.
 */
final class AcfStructure {

	/**
	 * Transform raw ACF field group arrays into structure-only report rows.
	 *
	 * @param  array<int,array<string,mixed>> $groups Raw ACF field group arrays.
	 * @return array<int,array{title:string,field_count:int,field_types:array<int,string>,post_types:array<int,string>}>
	 */
	public static function fromGroups( array $groups ): array {
		$out = array();

		foreach ( $groups as $group ) {
			$fields = isset( $group['fields'] ) && is_array( $group['fields'] )
				? $group['fields']
				: array();

			// Collect ONLY the 'type' key from each field — never label/default_value/value.
			$types = array();
			foreach ( $fields as $field ) {
				if ( isset( $field['type'] ) && is_string( $field['type'] ) ) {
					$types[] = $field['type'];
				}
			}
			$types = array_values( array_unique( $types ) );
			sort( $types );

			$out[] = array(
				'title'       => isset( $group['title'] ) ? (string) $group['title'] : '',
				'field_count' => count( $fields ),
				'field_types' => $types,
				'post_types'  => isset( $group['post_types'] ) && is_array( $group['post_types'] )
					? $group['post_types']
					: array(),
			);
		}

		return $out;
	}
}
