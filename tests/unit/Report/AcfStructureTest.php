<?php
namespace WordPressSniff\Tests\Unit\Report;

use PHPUnit\Framework\TestCase;
use WordPressSniff\Report\AcfStructure;

final class AcfStructureTest extends TestCase
{
	public function test_transforms_groups_to_structure_only(): void
	{
		$groups = array(
			array('title' => 'Hero', 'fields' => array(
				array('label' => 'Headline', 'type' => 'text', 'default_value' => 'SECRET DEFAULT'),
				array('label' => 'Image', 'type' => 'image'),
			), 'post_types' => array('page')),
		);
		$out = AcfStructure::fromGroups($groups);
		self::assertSame('Hero', $out[0]['title']);
		self::assertSame(2, $out[0]['field_count']);
		self::assertSame(array('page'), $out[0]['post_types']);
		self::assertSame(array('image', 'text'), $out[0]['field_types']); // unique, sorted
		// NO field values, defaults, or labels anywhere in the output
		$blob = json_encode($out);
		self::assertStringNotContainsString('SECRET DEFAULT', $blob);
		self::assertStringNotContainsString('Headline', $blob); // labels are NOT emitted
	}

	public function test_handles_empty_and_missing_keys(): void
	{
		self::assertSame(array(), AcfStructure::fromGroups(array()));
		$out = AcfStructure::fromGroups(array(array('title' => 'Bare')));
		self::assertSame(0, $out[0]['field_count']);
		self::assertSame(array(), $out[0]['field_types']);
		self::assertSame(array(), $out[0]['post_types']);
	}
}
