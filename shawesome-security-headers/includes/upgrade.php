<?php
/**
 * Updates of the stored data, so a later version knows what is migrated.
 *
 * - The network (or the single site) has a version for the tables and the
 *   network options: SHAWESOME_SH_DB_VERSION in the site option
 *   shawesome_sh_db_version.
 * - Each site has a version for its own options: SHAWESOME_SH_SCHEMA in the
 *   option shawesome_sh_schema. Sites are updated on their first request
 *   after an update, so large networks are not updated in one request.
 *
 * Both run on every request, but only write after an update.
 *
 * The version of the network data is only stored when both tables exist;
 * until then the update runs again on each request and a notice tells the
 * network (or site) admins.
 *
 * Version 1 of the site data and version 4 of the network data store the
 * defaults of this version: the plugin applies defaults when it reads a
 * value, so a later change of a default would otherwise change every site
 * that never saved its settings. Version 2 of the site data and version 5 of
 * the network data do the same for the general settings (includes/settings.php).
 *
 * @package Shawesome_Security_Headers
 */

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'SHAWESOME_SH_DB_VERSION', '5' );
define( 'SHAWESOME_SH_SCHEMA', '2' );

/**
 * Create or update the tables and store the network options with their
 * defaults when the version of the network data changed.
 */
function shawesome_sh_upgrade_network() {
	if ( SHAWESOME_SH_DB_VERSION === get_site_option( 'shawesome_sh_db_version' ) ) {
		return;
	}

	global $wpdb;
	require_once ABSPATH . 'wp-admin/includes/upgrade.php';

	dbDelta(
		'CREATE TABLE ' . shawesome_sh_reports_table() . " (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			blog_id bigint(20) unsigned NOT NULL,
			policy varchar(10) NOT NULL,
			directive varchar(64) NOT NULL,
			blocked varchar(191) CHARACTER SET ascii NOT NULL,
			count bigint(20) unsigned NOT NULL DEFAULT 1,
			first_seen datetime NOT NULL,
			last_seen datetime NOT NULL,
			status varchar(10) NOT NULL DEFAULT 'open',
			pages text NOT NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY report (blog_id,policy,directive,blocked),
			KEY last_seen (last_seen)
		) " . $wpdb->get_charset_collate() . ';'
	);

	dbDelta(
		'CREATE TABLE ' . shawesome_sh_report_days_table() . ' (
			blog_id bigint(20) unsigned NOT NULL,
			day date NOT NULL,
			policy varchar(10) NOT NULL,
			hits int(10) unsigned NOT NULL DEFAULT 0,
			dropped int(10) unsigned NOT NULL DEFAULT 0,
			PRIMARY KEY  (blog_id,day,policy)
		) ' . $wpdb->get_charset_collate() . ';'
	);

	if ( ! shawesome_sh_tables_exist() ) {
		return;
	}

	if ( is_multisite() ) {
		update_site_option( SHAWESOME_SH_NETWORK_OPTION, shawesome_sh_get_network_settings() );
		update_site_option( SHAWESOME_SH_CSP_NETWORK_OPTION, shawesome_sh_get_csp_network() );
	}

	update_site_option( SHAWESOME_SH_INSTALL_OPTION, shawesome_sh_get_install() );

	update_site_option( 'shawesome_sh_db_version', SHAWESOME_SH_DB_VERSION );
}
add_action( 'init', 'shawesome_sh_upgrade_network' );

/**
 * Whether both tables exist.
 *
 * @return bool
 */
function shawesome_sh_tables_exist() {
	global $wpdb;

	foreach ( array( shawesome_sh_reports_table(), shawesome_sh_report_days_table() ) as $table ) {
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- only after an update.
		if ( $table !== $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) ) ) {
			return false;
		}
	}

	return true;
}

/**
 * Tell the admins of the network (or the single site) when the tables could
 * not be created.
 */
function shawesome_sh_tables_notice() {
	if ( SHAWESOME_SH_DB_VERSION === get_site_option( 'shawesome_sh_db_version' ) || ! current_user_can( is_multisite() ? 'manage_network_options' : 'manage_options' ) ) {
		return;
	}
	?>
	<div class="notice notice-error">
		<p>
			<strong>shawesome Security Headers:</strong>
			<?php esc_html_e( 'The database tables for Content Security Policy reports could not be created, so reports are not stored. The PHP error log has the reason from the database.', 'shawesome-security-headers' ); ?>
		</p>
	</div>
	<?php
}
add_action( 'admin_notices', 'shawesome_sh_tables_notice' );
add_action( 'network_admin_notices', 'shawesome_sh_tables_notice' );

/**
 * Update the options of the current site to SHAWESOME_SH_SCHEMA.
 *
 * Version 1: store the header settings and the policy with their defaults;
 * the policy states explicitly that it does not inherit (see
 * shawesome_sh_get_csp()), so a later default for inheriting only applies
 * to sites without a stored policy.
 *
 * Version 2: store the general settings with their defaults.
 */
function shawesome_sh_upgrade_site() {
	$version = (string) get_option( 'shawesome_sh_schema', '' );

	if ( SHAWESOME_SH_SCHEMA === $version ) {
		return;
	}

	if ( '' === $version ) {
		update_option( SHAWESOME_SH_OPTION, shawesome_sh_get_settings() );
		update_option( SHAWESOME_SH_CSP_OPTION, shawesome_sh_get_csp() );
	}

	if ( version_compare( $version, '2', '<' ) ) {
		update_option( SHAWESOME_SH_PREFERENCES_OPTION, shawesome_sh_get_preferences() );
	}

	update_option( 'shawesome_sh_schema', SHAWESOME_SH_SCHEMA );
}
add_action( 'init', 'shawesome_sh_upgrade_site' );
