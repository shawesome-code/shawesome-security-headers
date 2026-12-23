<?php
/**
 * Remove the settings and the check results of every site, the network
 * values, the daily check and the state of its batches on uninstall, unless
 * the installation is set to keep its data. The daily check is removed
 * either way.
 *
 * @package Shawesome_Security_Headers
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

/**
 * Remove the options of the current site.
 */
function shawesome_sh_uninstall_site() {
	delete_option( 'shawesome_sh_settings' );
	delete_option( 'shawesome_sh_probe' );
	delete_option( 'shawesome_sh_csp' );
	delete_option( 'shawesome_sh_reports_seen' );
	delete_option( 'shawesome_sh_schema' );
	delete_option( 'shawesome_sh_preferences' );

	// Transients of the plugin: the check token, the limit per minute
	// (shawesome_sh_rate_{minute}) and invalid sources per user.
	global $wpdb;
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- own transients on uninstall, names with a variable part.
	$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s", $wpdb->esc_like( '_transient_shawesome_sh_' ) . '%', $wpdb->esc_like( '_transient_timeout_shawesome_sh_' ) . '%' ) );
}

wp_unschedule_hook( 'shawesome_sh_probe' );

// The installation setting "Keep settings and reports when the plugin is deleted".
$shawesome_sh_install = (array) get_site_option( 'shawesome_sh_install', array() );
if ( ! empty( $shawesome_sh_install['keep_data'] ) ) {
	return;
}

global $wpdb;
$wpdb->query( 'DROP TABLE IF EXISTS ' . $wpdb->base_prefix . 'shawesome_sh_reports' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- own table on uninstall.
$wpdb->query( 'DROP TABLE IF EXISTS ' . $wpdb->base_prefix . 'shawesome_sh_report_days' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- own table on uninstall.
delete_site_option( 'shawesome_sh_db_version' );
delete_site_option( 'shawesome_sh_install' );

if ( is_multisite() ) {
	delete_site_option( 'shawesome_sh_probe_offset' );
	delete_site_option( 'shawesome_sh_probe_queue' );
	delete_site_option( 'shawesome_sh_network' );
	delete_site_option( 'shawesome_sh_csp_network' );
	delete_site_option( 'shawesome_sh_csp_suggestions' );
	delete_site_option( 'shawesome_sh_reports_seen' );

	foreach ( get_sites(
		array(
			'number' => 0,
			'fields' => 'ids',
		)
	) as $shawesome_sh_site_id ) {
		switch_to_blog( $shawesome_sh_site_id );
		shawesome_sh_uninstall_site();
		restore_current_blog();
	}
} else {
	shawesome_sh_uninstall_site();
}
