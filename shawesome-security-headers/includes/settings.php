<?php
/**
 * General settings: per site whether reports of the site policy are collected
 * and how long they are kept; for the installation whether the sites are
 * checked automatically and whether uninstalling keeps the data. On a single
 * site all of them are on the tab "Settings"; in a network the settings of
 * the installation are on the tab "Settings" of the network admin, or, when
 * the plugin is active on single sites only, on the tab "Settings" of those
 * sites for users who manage the network (see shawesome_sh_install_on_site()).
 *
 * @package Shawesome_Security_Headers
 */

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'SHAWESOME_SH_PREFERENCES_OPTION', 'shawesome_sh_preferences' );
define( 'SHAWESOME_SH_INSTALL_OPTION', 'shawesome_sh_install' );

/**
 * Retention periods of the reports a site can choose, in days. The default is
 * SHAWESOME_SH_REPORT_DAYS.
 *
 * @return int[]
 */
function shawesome_sh_retention_choices() {
	return array( 7, SHAWESOME_SH_REPORT_DAYS, 90 );
}

/**
 * Settings of a site, with the default for each missing or invalid value.
 *
 * @param int $blog_id Site ID, 0 for the current site.
 * @return array{reports: bool, report_days: int}
 */
function shawesome_sh_get_preferences( $blog_id = 0 ) {
	$saved = $blog_id && is_multisite() ? get_blog_option( $blog_id, SHAWESOME_SH_PREFERENCES_OPTION, array() ) : get_option( SHAWESOME_SH_PREFERENCES_OPTION, array() );
	$saved = (array) $saved;
	$days  = isset( $saved['report_days'] ) ? (int) $saved['report_days'] : 0;

	return array(
		'reports'     => isset( $saved['reports'] ) ? (bool) $saved['reports'] : true,
		'report_days' => in_array( $days, shawesome_sh_retention_choices(), true ) ? $days : SHAWESOME_SH_REPORT_DAYS,
	);
}

/**
 * Settings of the installation (the network, or the single site), with the
 * default for each missing value.
 *
 * @return array{check: bool, keep_data: bool}
 */
function shawesome_sh_get_install() {
	$saved = (array) get_site_option( SHAWESOME_SH_INSTALL_OPTION, array() );

	return array(
		'check'     => isset( $saved['check'] ) ? (bool) $saved['check'] : true,
		'keep_data' => ! empty( $saved['keep_data'] ),
	);
}

/**
 * Save the settings of the site, and on a single site those of the
 * installation (posted to admin-post.php?action=shawesome_sh_save_preferences).
 */
function shawesome_sh_save_preferences() {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'Sorry, you are not allowed to manage options for this site.', 'shawesome-security-headers' ), '', array( 'response' => 403 ) );
	}
	check_admin_referer( 'shawesome_sh_save_preferences' );

	$days = isset( $_POST['report_days'] ) ? absint( $_POST['report_days'] ) : 0;

	update_option(
		SHAWESOME_SH_PREFERENCES_OPTION,
		array(
			'reports'     => ! empty( $_POST['reports'] ),
			'report_days' => in_array( $days, shawesome_sh_retention_choices(), true ) ? $days : SHAWESOME_SH_REPORT_DAYS,
		)
	);

	if ( shawesome_sh_install_on_site() ) {
		shawesome_sh_store_install();
	}

	// The report address is part of the policy.
	shawesome_sh_sync_and_check();

	wp_safe_redirect(
		shawesome_sh_page_url(
			array(
				'tab'     => 'settings',
				'updated' => 'settings',
			)
		)
	);
	exit;
}
add_action( 'admin_post_shawesome_sh_save_preferences', 'shawesome_sh_save_preferences' );

/**
 * Save the settings of the installation in the network admin (posted to
 * admin-post.php?action=shawesome_sh_save_install).
 */
function shawesome_sh_save_install() {
	if ( ! current_user_can( 'manage_network_options' ) ) {
		wp_die( esc_html__( 'Sorry, you are not allowed to manage options for this network.', 'shawesome-security-headers' ), '', array( 'response' => 403 ) );
	}
	check_admin_referer( 'shawesome_sh_save_install' );

	shawesome_sh_store_install();

	wp_safe_redirect(
		shawesome_sh_network_page_url(
			array(
				'tab'     => 'settings',
				'updated' => 'settings',
			)
		)
	);
	exit;
}
add_action( 'admin_post_shawesome_sh_save_install', 'shawesome_sh_save_install' );

/**
 * Whether the tab "Settings" of the current site shows the settings of the
 * installation to the current user: on a single site, and in a network where
 * the plugin is not active for the whole network (so there is no network
 * admin page) to users who manage the network.
 *
 * @return bool
 */
function shawesome_sh_install_on_site() {
	return ! shawesome_sh_network_active() && current_user_can( is_multisite() ? 'manage_network_options' : 'manage_options' );
}

/**
 * Store the posted settings of the installation. The caller checks the
 * capability and the nonce.
 */
function shawesome_sh_store_install() {
	// phpcs:disable WordPress.Security.NonceVerification.Missing -- checked by the caller.
	update_site_option(
		SHAWESOME_SH_INSTALL_OPTION,
		array(
			'check'     => ! empty( $_POST['check'] ),
			'keep_data' => ! empty( $_POST['keep_data'] ),
		)
	);
	// phpcs:enable
}

/**
 * Render the tab "Settings" of a site: a card for the reports and, where
 * shawesome_sh_install_on_site() allows it, a card for the installation.
 */
function shawesome_sh_render_preferences() {
	$preferences = shawesome_sh_get_preferences();
	$description = __( 'When off, the site policy asks browsers for no reports, the site drops reports it still receives, and there are no suggestions from reports. Report-only then shows nothing, so use it only with an enforced policy. Stored reports are kept until they expire.', 'shawesome-security-headers' );
	if ( shawesome_sh_network_active() ) {
		$description .= ' ' . __( 'Reports of the network policy are still collected.', 'shawesome-security-headers' );
	}

	shawesome_sh_render_settings_start( 'shawesome_sh_save_preferences' );
	?>
	<section class="shawesome-sh-box">
		<header class="shawesome-sh-box-head">
			<div class="shawesome-sh-box-title">
				<h2><?php esc_html_e( 'Reports', 'shawesome-security-headers' ); ?></h2>
				<span><?php esc_html_e( 'Violations of the Content Security Policy that browsers send to this site.', 'shawesome-security-headers' ); ?></span>
			</div>
		</header>
		<?php shawesome_sh_render_switch_row( 'reports', __( 'Collect reports of the site policy', 'shawesome-security-headers' ), $description, $preferences['reports'] ); ?>
		<div class="shawesome-sh-setting">
			<div>
				<label for="shawesome-sh-report_days" class="shawesome-sh-setting__title"><?php esc_html_e( 'Keep reports for', 'shawesome-security-headers' ); ?></label>
				<p id="shawesome-sh-report_days-description"><?php esc_html_e( 'Reports are deleted this long after they last occurred, with the daily cleanup.', 'shawesome-security-headers' ); ?></p>
			</div>
			<select id="shawesome-sh-report_days" name="report_days" aria-describedby="shawesome-sh-report_days-description">
				<?php foreach ( shawesome_sh_retention_choices() as $days ) : ?>
					<option value="<?php echo esc_attr( (string) $days ); ?>" <?php selected( $preferences['report_days'], $days ); ?>>
						<?php
						/* translators: %d: number of days */
						echo esc_html( sprintf( _n( '%d day', '%d days', $days, 'shawesome-security-headers' ), $days ) );
						?>
					</option>
				<?php endforeach; ?>
			</select>
		</div>
	</section>
	<?php
	if ( shawesome_sh_install_on_site() ) {
		shawesome_sh_render_install_card();
	}

	shawesome_sh_render_settings_end();
}

/**
 * Render the tab "Settings" of the network admin.
 */
function shawesome_sh_render_install() {
	shawesome_sh_render_settings_start( 'shawesome_sh_save_install' );
	shawesome_sh_render_install_card();
	shawesome_sh_render_settings_end();
}

/**
 * Render the start of a settings form. admin.js tracks its changes in the
 * bar at the end (see shawesome_sh_render_settings_end()).
 *
 * @param string $action Action and nonce name of the form.
 */
function shawesome_sh_render_settings_start( $action ) {
	?>
	<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php?action=' . $action ) ); ?>" class="shawesome-sh-settings" data-dirty="<?php esc_attr_e( 'Unsaved changes', 'shawesome-security-headers' ); ?>">
		<?php wp_nonce_field( $action ); ?>
	<?php
}

/**
 * Render the bar to save at the end of a settings form and close the form.
 */
function shawesome_sh_render_settings_end() {
	// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only.
	$saved = isset( $_GET['updated'] ) && 'settings' === $_GET['updated'];
	?>
		<div class="shawesome-sh-bar">
			<span class="shawesome-sh-bar__state" aria-live="polite"><?php echo esc_html( $saved ? __( 'Saved', 'shawesome-security-headers' ) : __( 'No changes', 'shawesome-security-headers' ) ); ?></span>
			<button type="button" class="button-link shawesome-sh-bar__discard" hidden><?php esc_html_e( 'Discard', 'shawesome-security-headers' ); ?></button>
			<?php submit_button( __( 'Save settings', 'shawesome-security-headers' ), 'primary', 'submit', false ); ?>
		</div>
	</form>
	<?php
}

/**
 * Render the card with the settings of the installation.
 */
function shawesome_sh_render_install_card() {
	$install = shawesome_sh_get_install();
	$check   = shawesome_sh_network_active()
		? __( 'Checks all sites daily and after changes to the network.', 'shawesome-security-headers' )
		: __( 'Checks the site daily.', 'shawesome-security-headers' );
	?>
	<section class="shawesome-sh-box">
		<header class="shawesome-sh-box-head">
			<div class="shawesome-sh-box-title">
				<h2><?php esc_html_e( 'Checks and uninstall', 'shawesome-security-headers' ); ?></h2>
				<?php if ( is_multisite() ) : ?>
					<span><?php esc_html_e( 'Applies to all sites of the network.', 'shawesome-security-headers' ); ?></span>
				<?php endif; ?>
			</div>
		</header>
		<?php
		shawesome_sh_render_switch_row( 'check', __( 'Automatic checks', 'shawesome-security-headers' ), $check . ' ' . __( 'Turn off only if the server blocks requests of the site to itself. Without checks, the plugin does not notice headers the server adds later and may send them twice. Checks after saving and with Check now still run.', 'shawesome-security-headers' ), $install['check'] );
		shawesome_sh_render_switch_row( 'keep_data', __( 'Keep settings and reports when the plugin is deleted', 'shawesome-security-headers' ), __( 'When off, deleting the plugin removes its settings, policies and reports. The blocks in the .htaccess are removed on deactivation either way.', 'shawesome-security-headers' ), $install['keep_data'] );
		?>
	</section>
	<?php
}

/**
 * Render a setting with a switch: title and description, the switch on the
 * right.
 *
 * @param string $name        Field name, also part of the ID.
 * @param string $title       Title, the label of the switch.
 * @param string $description Description.
 * @param bool   $checked     Whether the switch is on.
 */
function shawesome_sh_render_switch_row( $name, $title, $description, $checked ) {
	$id = 'shawesome-sh-' . $name;
	?>
	<div class="shawesome-sh-setting">
		<div>
			<label for="<?php echo esc_attr( $id ); ?>" class="shawesome-sh-setting__title"><?php echo esc_html( $title ); ?></label>
			<p id="<?php echo esc_attr( $id . '-description' ); ?>"><?php echo esc_html( $description ); ?></p>
		</div>
		<input type="checkbox" role="switch" class="shawesome-sh-toggle" id="<?php echo esc_attr( $id ); ?>" name="<?php echo esc_attr( $name ); ?>" value="1" aria-describedby="<?php echo esc_attr( $id . '-description' ); ?>" <?php checked( $checked ); ?>>
	</div>
	<?php
}
