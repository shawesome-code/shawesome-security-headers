<?php
/**
 * The page of a site in the "shawesome" menu, with the tabs Overview and
 * Headers.
 *
 * @package Shawesome_Security_Headers
 */

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * URL of the page.
 *
 * @param array<string, string> $args Query arguments.
 * @return string
 */
function shawesome_sh_page_url( $args = array() ) {
	return add_query_arg( $args, admin_url( 'admin.php?page=shawesome-security-headers' ) );
}

/**
 * The shawesome mark as a data URI for the menu. WordPress repaints it to
 * match the admin color scheme.
 *
 * @return string
 */
function shawesome_sh_menu_icon() {
	$svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"><g fill="#a7aaad"><rect x="5" y="5" width="17" height="17" rx="4.5"/><rect x="26" y="5" width="17" height="17" rx="4.5"/><rect x="5" y="26" width="17" height="17" rx="4.5"/><rect x="28.5" y="28.5" width="17" height="17" rx="4.5"/></g></svg>';

	return 'data:image/svg+xml;base64,' . base64_encode( $svg ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode
}

/**
 * Add the page of the site to the "shawesome" menu. The menu is created here
 * unless another shawesome plugin already added it (same slug, so all
 * shawesome plugins share it).
 */
function shawesome_sh_admin_menu() {
	global $admin_page_hooks;

	$own_menu = empty( $admin_page_hooks['shawesome'] );
	if ( $own_menu ) {
		add_menu_page( 'shawesome', 'shawesome', 'manage_options', 'shawesome', '__return_null', shawesome_sh_menu_icon(), 81 );
	}

	$hook = add_submenu_page(
		'shawesome',
		__( 'Security Headers', 'shawesome-security-headers' ),
		__( 'Security Headers', 'shawesome-security-headers' ),
		'manage_options',
		'shawesome-security-headers',
		'shawesome_sh_render_page'
	);

	// WordPress repeats a new menu as its first entry; the menu has no page of its own.
	if ( $own_menu ) {
		remove_submenu_page( 'shawesome', 'shawesome' );
	}

	add_action( 'load-' . $hook, 'shawesome_sh_load_page' );
}
add_action( 'admin_menu', 'shawesome_sh_admin_menu' );

/**
 * Load the styles and the script of the page, and run an action on the
 * Reports tab.
 */
function shawesome_sh_load_page() {
	wp_enqueue_style( 'shawesome-sh-admin', plugins_url( 'admin.css', __FILE__ ), array(), SHAWESOME_SH_VERSION );
	wp_enqueue_script( 'shawesome-sh-admin', plugins_url( 'admin.js', __FILE__ ), array(), SHAWESOME_SH_VERSION, true );

	shawesome_sh_report_bulk( is_network_admin() );
}

/**
 * Add a "Settings" link to the plugin row in Plugins.
 *
 * @param string[] $links Action links.
 * @return string[]
 */
function shawesome_sh_action_links( $links ) {
	array_unshift( $links, '<a href="' . esc_url( shawesome_sh_page_url() ) . '">' . esc_html__( 'Settings', 'shawesome-security-headers' ) . '</a>' );

	return $links;
}
add_filter( 'plugin_action_links_' . plugin_basename( dirname( __DIR__ ) . '/shawesome-security-headers.php' ), 'shawesome_sh_action_links' );

/**
 * Add links to the WordPress.org page and its reviews to the plugin row,
 * unless the shared shawesome admin code already does.
 *
 * @param string[]             $meta Row meta.
 * @param string               $file Plugin file.
 * @param array<string, mixed> $data Plugin data.
 * @return string[]
 */
function shawesome_sh_row_meta( $meta, $file, $data ) {
	if ( empty( $data['slug'] ) || plugin_basename( dirname( __DIR__ ) . '/shawesome-security-headers.php' ) !== $file || function_exists( 'shawesome_admin_plugin_row_meta' ) ) {
		return $meta;
	}

	$url    = 'https://wordpress.org/plugins/' . $data['slug'] . '/';
	$meta[] = '<a href="' . esc_url( $url ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'WordPress.org Plugin Page &#187;', 'shawesome-security-headers' ) . '</a>';
	$meta[] = '<a href="' . esc_url( $url . '#reviews' ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'Reviews', 'shawesome-security-headers' ) . '</a>';

	return $meta;
}
add_filter( 'plugin_row_meta', 'shawesome_sh_row_meta', 10, 3 );

/**
 * Save the settings of the site (posted to admin-post.php?action=shawesome_sh_save).
 */
function shawesome_sh_save_settings() {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'Sorry, you are not allowed to manage options for this site.', 'shawesome-security-headers' ), '', array( 'response' => 403 ) );
	}
	check_admin_referer( 'shawesome_sh_save' );

	$settings = shawesome_sh_get_settings();
	$network  = shawesome_sh_get_network_settings();
	$locked   = shawesome_sh_locked_keys();

	foreach ( shawesome_sh_headers() as $key => $header ) {
		$posted = isset( $_POST[ $key ] ) ? sanitize_text_field( wp_unslash( $_POST[ $key ] ) ) : null;
		$valid  = null !== $posted && isset( $header['values'][ $posted ] );

		if ( $valid && ! in_array( $key, $locked, true ) && shawesome_sh_meets_minimum( $key, $posted, $network[ $key ] ) ) {
			$settings[ $key ] = $posted;
		}
	}

	// Only rows with the switch post it; the others keep their state.
	$shown  = isset( $_POST['static_shown'] ) ? array_map( 'sanitize_key', (array) wp_unslash( $_POST['static_shown'] ) ) : array();
	$static = isset( $_POST['static'] ) ? array_map( 'sanitize_key', (array) wp_unslash( $_POST['static'] ) ) : array();
	$shown  = array_intersect( $shown, shawesome_sh_static_keys() );

	$settings['static_off'] = array_values( array_unique( array_merge( array_diff( $settings['static_off'], $shown ), array_diff( $shown, $static ) ) ) );

	update_option( SHAWESOME_SH_OPTION, $settings );

	shawesome_sh_sync_and_check();

	wp_safe_redirect(
		shawesome_sh_page_url(
			array(
				'tab'     => 'headers',
				'updated' => 'settings',
			)
		)
	);
	exit;
}
add_action( 'admin_post_shawesome_sh_save', 'shawesome_sh_save_settings' );

/**
 * Check the headers of the site now (posted to admin-post.php?action=shawesome_sh_check).
 */
function shawesome_sh_check_now() {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'Sorry, you are not allowed to manage options for this site.', 'shawesome-security-headers' ), '', array( 'response' => 403 ) );
	}
	check_admin_referer( 'shawesome_sh_check' );

	shawesome_sh_run_probe();

	wp_safe_redirect( shawesome_sh_page_url( array( 'updated' => 'checked' ) ) );
	exit;
}
add_action( 'admin_post_shawesome_sh_check', 'shawesome_sh_check_now' );

/**
 * Render the notice after saving or checking.
 */
function shawesome_sh_render_notice() {
	$texts = array(
		'settings'          => __( 'Settings saved.', 'shawesome-security-headers' ),
		'checked'           => __( 'Check finished.', 'shawesome-security-headers' ),
		'scheduled'         => __( 'The check of the selected sites has started. The results appear in the list within a few minutes.', 'shawesome-security-headers' ),
		'cleared'           => __( 'Reports deleted.', 'shawesome-security-headers' ),
		'reports'           => __( 'Reports updated.', 'shawesome-security-headers' ),
		'htaccess'          => __( 'The .htaccess was updated.', 'shawesome-security-headers' ),
		'htaccess-failed'   => __( 'The .htaccess could not be written.', 'shawesome-security-headers' ),
		'htaccess-reverted' => __( 'The site answered with a server error after the change, so the block was removed from the .htaccess again.', 'shawesome-security-headers' ),
		'htaccess-exposed'  => __( 'Visitors can download the .htaccess, so it would show the addresses of the sites of the network. The block for pages was removed again. Deny access to .ht files on the server in front of Apache, for example with "location ~ /\.ht { deny all; }" in Nginx.', 'shawesome-security-headers' ),
	);
	// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only.
	$updated = isset( $_GET['updated'] ) ? sanitize_key( wp_unslash( $_GET['updated'] ) ) : '';

	if ( isset( $texts[ $updated ] ) ) {
		$error = in_array( $updated, array( 'htaccess-failed', 'htaccess-reverted', 'htaccess-exposed' ), true );
		printf( '<div class="notice %s is-dismissible"><p>%s</p></div>', $error ? 'notice-error' : 'notice-success', esc_html( $texts[ $updated ] ) );
	}
}

/**
 * Texts of the probe targets and of the errors of a check.
 *
 * @return array{targets: array<string, string>, errors: array<string, string>}
 */
function shawesome_sh_probe_texts() {
	return array(
		'targets' => array(
			'pages'  => __( 'Pages', 'shawesome-security-headers' ),
			'live'   => __( 'Pages as visitors get them', 'shawesome-security-headers' ),
			'static' => __( 'Static files', 'shawesome-security-headers' ),
		),
		'errors'  => array(
			/* translators: %s: error message */
			'unreachable' => __( 'The site could not reach itself; the server or a firewall may block loopback requests (%s).', 'shawesome-security-headers' ),
			/* translators: %s: error message */
			'timeout'     => __( 'The request timed out (%s).', 'shawesome-security-headers' ),
			/* translators: %s: error message */
			'ssl'         => __( 'The SSL certificate could not be verified (%s).', 'shawesome-security-headers' ),
			/* translators: %s: HTTP status */
			'auth'        => __( 'The site asks for a password (HTTP authentication, status %s).', 'shawesome-security-headers' ),
			/* translators: %s: HTTP status */
			'maintenance' => __( 'The site is in maintenance mode (status %s).', 'shawesome-security-headers' ),
			/* translators: %s: address */
			'redirect'    => __( 'The address redirects to another domain: %s', 'shawesome-security-headers' ),
			/* translators: %s: HTTP status */
			'http'        => __( 'The server answered with status %s.', 'shawesome-security-headers' ),
		),
	);
}

/**
 * Texts of the deprecated headers, by header name.
 *
 * @return array<string, string>
 */
function shawesome_sh_deprecated_texts() {
	return array(
		'X-XSS-Protection' => __( 'Ignored by current browsers; in older ones it could leak data between sites. Content-Security-Policy replaces it. Remove it from the server configuration.', 'shawesome-security-headers' ),
		'Expect-CT'        => __( 'Browsers check Certificate Transparency on their own now. Safe to remove.', 'shawesome-security-headers' ),
		'Public-Key-Pins'  => __( 'Removed from browsers, as a wrong pin could lock visitors out. Safe to remove.', 'shawesome-security-headers' ),
		'Feature-Policy'   => __( 'Replaced by Permissions-Policy. Remove it from the server configuration.', 'shawesome-security-headers' ),
	);
}

/**
 * Texts of the headers on the settings page, by setting key. Every value has a
 * label and a description. Some have a warning, 'danger' marks the risky ones.
 *
 * @return array<string, array<string, mixed>>
 */
function shawesome_sh_header_texts() {
	$off    = array(
		'label' => __( 'Do not send', 'shawesome-security-headers' ),
		'desc'  => __( 'The plugin leaves the header alone, e.g. because the web server already sends it.', 'shawesome-security-headers' ),
	);
	$embeds = __( 'Embedded services that need to know the embedding site can stop working, e.g. YouTube videos.', 'shawesome-security-headers' );
	$server = __( 'Only covers what WordPress delivers itself, such as pages and feeds. Uploads come directly from the web server, which has to send the header for them.', 'shawesome-security-headers' );

	return array(
		'frame_options'         => array(
			'short'  => __( 'Who may show this site in a frame.', 'shawesome-security-headers' ),
			'note'   => __( 'Embeds of posts in other websites keep working.', 'shawesome-security-headers' ),
			'values' => array(
				'SAMEORIGIN' => array(
					'label' => __( 'Same domain only', 'shawesome-security-headers' ),
					'desc'  => __( 'Only pages of this domain may frame the site. Page builders keep working.', 'shawesome-security-headers' ),
				),
				'DENY'       => array(
					'label' => __( 'Nobody', 'shawesome-security-headers' ),
					'desc'  => __( 'No page may frame the site, not even its own.', 'shawesome-security-headers' ),
					'warn'  => __( 'Breaks Elementor and other page builders – their editors show the site in a frame.', 'shawesome-security-headers' ),
				),
				''           => array(
					'label' => $off['label'],
					'desc'  => __( 'The plugin leaves the header alone, e.g. because the web server already sends it or other websites should frame the site.', 'shawesome-security-headers' ),
				),
			),
		),
		'referrer_policy'       => array(
			'short'  => __( 'How much of the address is shared on links.', 'shawesome-security-headers' ),
			'values' => array(
				'strict-origin-when-cross-origin' => array(
					'label' => __( 'Balanced', 'shawesome-security-headers' ),
					'desc'  => __( 'Full address within the site, only the domain to other websites, nothing from HTTPS to HTTP. Same as the browser default.', 'shawesome-security-headers' ),
				),
				'no-referrer'                     => array(
					'label' => __( 'Nothing', 'shawesome-security-headers' ),
					'desc'  => __( 'Sends nothing, not even within the site.', 'shawesome-security-headers' ),
					'warn'  => $embeds,
				),
				'same-origin'                     => array(
					'label' => __( 'Within the site only', 'shawesome-security-headers' ),
					'desc'  => __( 'Full address within the site, nothing to other websites.', 'shawesome-security-headers' ),
					'warn'  => $embeds,
				),
				'strict-origin'                   => array(
					'label' => __( 'Domain only, HTTPS-safe', 'shawesome-security-headers' ),
					'desc'  => __( 'Only the domain, also within the site; nothing from HTTPS to HTTP.', 'shawesome-security-headers' ),
				),
				'no-referrer-when-downgrade'      => array(
					'label' => __( 'Full address, HTTPS-safe', 'shawesome-security-headers' ),
					'desc'  => __( 'Full address to all websites, nothing from HTTPS to HTTP.', 'shawesome-security-headers' ),
					'warn'  => __( 'Other websites see paths and query strings.', 'shawesome-security-headers' ),
				),
				'unsafe-url'                      => array(
					'label'  => __( 'Full address everywhere', 'shawesome-security-headers' ),
					'desc'   => __( 'Full address to all websites, also from HTTPS to HTTP.', 'shawesome-security-headers' ),
					'warn'   => __( 'Not recommended: paths and query strings can be read on the network.', 'shawesome-security-headers' ),
					'danger' => true,
				),
				''                                => $off,
			),
		),
		'content_type_options'  => array(
			'short'  => __( 'Stops browsers guessing file types.', 'shawesome-security-headers' ),
			'note'   => $server,
			'values' => array(
				'nosniff' => array(
					'label' => __( 'Enforce stated type', 'shawesome-security-headers' ),
					'desc'  => __( 'Browsers stick to the type the server states.', 'shawesome-security-headers' ),
				),
				''        => $off,
			),
		),
		'strict_transport'      => array(
			'short'  => __( 'Forces browsers to use HTTPS.', 'shawesome-security-headers' ),
			'note'   => shawesome_sh_uses_https()
				? __( 'Only for sites fully on HTTPS. Browsers remember the header for the whole duration, so it cannot simply be turned off again.', 'shawesome-security-headers' )
				: __( 'This site does not use HTTPS, so the header is not sent. Browsers ignore it over HTTP.', 'shawesome-security-headers' ),
			'values' => array(
				'max-age=31536000'                    => array(
					'label' => __( 'One year', 'shawesome-security-headers' ),
					'desc'  => __( 'Browsers only use HTTPS for this domain for a year.', 'shawesome-security-headers' ),
				),
				'max-age=300'                         => array(
					'label' => __( 'Test', 'shawesome-security-headers' ),
					'desc'  => __( 'Browsers only use HTTPS for this domain for five minutes. Good for a first test.', 'shawesome-security-headers' ),
				),
				'max-age=31536000; includeSubDomains' => array(
					'label' => __( 'One year with subdomains', 'shawesome-security-headers' ),
					'desc'  => __( 'Browsers only use HTTPS for this domain and all its subdomains for a year.', 'shawesome-security-headers' ),
					'warn'  => __( 'Subdomains without HTTPS can no longer be reached. In a network with subdomains, this also affects its other sites.', 'shawesome-security-headers' ),
				),
				'max-age=63072000; includeSubDomains; preload' => array(
					'label'  => __( 'Two years with preload', 'shawesome-security-headers' ),
					'desc'   => __( 'Two years with all subdomains, and ready for the preload list built into browsers.', 'shawesome-security-headers' ),
					'warn'   => __( 'Hard to undo: leaving the preload list can take months.', 'shawesome-security-headers' ),
					'danger' => true,
				),
				''                                    => $off,
			),
		),
		'permissions_policy'    => array(
			'short'  => __( 'Which browser features a page may use.', 'shawesome-security-headers' ),
			'note'   => __( 'Blocked features also stop working for the site itself, e.g. a store finder that asks for the location.', 'shawesome-security-headers' ),
			'values' => array(
				'camera=(), microphone=(), geolocation=()' => array(
					'label' => __( 'Block camera, microphone, location', 'shawesome-security-headers' ),
					'desc'  => __( 'Neither the site nor embedded content may use the camera, the microphone or the location.', 'shawesome-security-headers' ),
				),
				'camera=(), microphone=(), geolocation=(), payment=(), usb=()' => array(
					'label' => __( 'Block more', 'shawesome-security-headers' ),
					'desc'  => __( 'Also blocks payments through the browser and USB devices.', 'shawesome-security-headers' ),
					'warn'  => __( 'Payment buttons such as Apple Pay or Google Pay can stop working.', 'shawesome-security-headers' ),
				),
				''                                         => $off,
			),
		),
		'opener_policy'         => array(
			'short'  => __( 'Separates this site from other windows.', 'shawesome-security-headers' ),
			'values' => array(
				'same-origin-allow-popups' => array(
					'label' => __( 'Keep own popups', 'shawesome-security-headers' ),
					'desc'  => __( 'Separates the site from other windows, but keeps the windows it opens itself.', 'shawesome-security-headers' ),
				),
				'same-origin'              => array(
					'label' => __( 'Full separation', 'shawesome-security-headers' ),
					'desc'  => __( 'Separates the site from all windows of other websites.', 'shawesome-security-headers' ),
					'warn'  => __( 'Logins and payments in popups can stop working, e.g. sign-in with Google or PayPal.', 'shawesome-security-headers' ),
				),
				'unsafe-none'              => array(
					'label' => __( 'No separation', 'shawesome-security-headers' ),
					'desc'  => __( 'The browser default: windows of other websites can stay connected to the site.', 'shawesome-security-headers' ),
				),
				''                         => $off,
			),
		),
		'resource_policy'       => array(
			'short'  => __( 'Which websites may load responses of this site.', 'shawesome-security-headers' ),
			'note'   => $server,
			'values' => array(
				'same-site'    => array(
					'label' => __( 'Same site', 'shawesome-security-headers' ),
					'desc'  => __( 'Only pages of this domain and its subdomains may load the responses.', 'shawesome-security-headers' ),
				),
				'same-origin'  => array(
					'label' => __( 'Same domain only', 'shawesome-security-headers' ),
					'desc'  => __( 'Only pages of exactly this domain may load the responses.', 'shawesome-security-headers' ),
				),
				'cross-origin' => array(
					'label' => __( 'All websites', 'shawesome-security-headers' ),
					'desc'  => __( 'All websites may load the responses.', 'shawesome-security-headers' ),
				),
				''             => $off,
			),
		),
		'cross_domain_policies' => array(
			'short'  => __( 'Cross-domain rules for old plugins such as Flash.', 'shawesome-security-headers' ),
			'values' => array(
				'none'            => array(
					'label' => __( 'None', 'shawesome-security-headers' ),
					'desc'  => __( 'No cross-domain policy file counts.', 'shawesome-security-headers' ),
				),
				'master-only'     => array(
					'label' => __( 'Main file only', 'shawesome-security-headers' ),
					'desc'  => __( 'Only the policy file in the root of the domain counts.', 'shawesome-security-headers' ),
				),
				'by-content-type' => array(
					'label' => __( 'By content type', 'shawesome-security-headers' ),
					'desc'  => __( 'Only policy files with the right content type count.', 'shawesome-security-headers' ),
				),
				'by-ftp-filename' => array(
					'label' => __( 'By file name', 'shawesome-security-headers' ),
					'desc'  => __( 'Only policy files named crossdomain.xml count, for FTP.', 'shawesome-security-headers' ),
				),
				'all'             => array(
					'label'  => __( 'All', 'shawesome-security-headers' ),
					'desc'   => __( 'All policy files count.', 'shawesome-security-headers' ),
					'warn'   => __( 'Not recommended: other websites could read data through a forgotten policy file.', 'shawesome-security-headers' ),
					'danger' => true,
				),
				''                => $off,
			),
		),
	);
}

/**
 * Status of a header value. Values set externally may be any value; they are
 * compared without regard to case.
 *
 * @param string               $value       Header value.
 * @param string               $recommended Recommended value of the header.
 * @param array<string, mixed> $option      Texts of the value, empty for an unknown value.
 * @return array{class: string, text: string}
 */
function shawesome_sh_value_status( $value, $recommended, $option ) {
	if ( 0 === strcasecmp( $value, $recommended ) ) {
		return array(
			'class' => 'is-recommended',
			'text'  => __( 'Recommended', 'shawesome-security-headers' ),
		);
	}

	if ( '' === $value ) {
		return array(
			'class' => 'is-off',
			'text'  => __( 'Not sent', 'shawesome-security-headers' ),
		);
	}

	if ( ! empty( $option['danger'] ) ) {
		return array(
			'class' => 'is-danger',
			'text'  => __( 'Risky', 'shawesome-security-headers' ),
		);
	}

	return array(
		'class' => 'is-custom',
		'text'  => __( 'Custom', 'shawesome-security-headers' ),
	);
}

/**
 * Text of a value in the dropdown.
 *
 * @param string $value       Header value.
 * @param string $recommended Recommended value of the header.
 * @param array  $option      Texts of the value.
 * @return string
 */
function shawesome_sh_option_text( $value, $recommended, $option ) {
	$text = '' === $value ? $option['label'] : $option['label'] . ' — ' . $value;

	/* translators: %s: label and value of a header */
	return $value === $recommended ? sprintf( __( '%s (recommended)', 'shawesome-security-headers' ), $text ) : $text;
}

/**
 * Render the mark of a header that is off by default, explained by the note
 * below the card (see shawesome_sh_render_opt_in_note()).
 *
 * @param string $key Setting key.
 */
function shawesome_sh_render_opt_in_mark( $key ) {
	if ( '' === shawesome_sh_headers()[ $key ]['default'] ) {
		echo ' <a href="#shawesome-sh-opt-in" class="shawesome-sh-opt-in" aria-label="' . esc_attr__( 'Off by default, see note', 'shawesome-security-headers' ) . '">*</a>';
	}
}

/**
 * Render the note on the headers that are off by default.
 *
 * @param string $text Note.
 */
function shawesome_sh_render_opt_in_note( $text ) {
	printf( '<p id="shawesome-sh-opt-in" class="shawesome-sh-footnote">* %s</p>', esc_html( $text ) );
}

/**
 * Render the read-only row of a header the site cannot change: set
 * externally, or set by the network (by the main site when the plugin is not
 * active for the whole network, see shawesome_sh_locked_keys()).
 *
 * @param string                                                              $key    Setting key.
 * @param array{status: string, value: string, conflict: bool, network: bool} $result Evaluation of the header.
 */
function shawesome_sh_render_readonly_row( $key, $result ) {
	$header   = shawesome_sh_headers()[ $key ];
	$external = 'external' === $result['status'];
	$network  = shawesome_sh_network_active();
	?>
	<div class="shawesome-sh-row">
		<div class="shawesome-sh-about">
			<span><code><?php echo esc_html( $header['header'] ); ?></code><?php shawesome_sh_render_opt_in_mark( $key ); ?></span>
			<span class="shawesome-sh-short"><?php echo esc_html( shawesome_sh_header_texts()[ $key ]['short'] ); ?></span>
			<span class="shawesome-sh-status is-off"><?php echo esc_html( $external ? __( 'Set externally', 'shawesome-security-headers' ) : ( $network ? __( 'Set by the network', 'shawesome-security-headers' ) : __( 'Set by the main site', 'shawesome-security-headers' ) ) ); ?></span>
		</div>
		<div class="shawesome-sh-control">
			<code><?php echo esc_html( $header['header'] . ': ' . ( '' === $result['value'] ? '—' : $result['value'] ) ); ?></code>
			<p>
				<?php
				echo esc_html(
					$external
						? __( 'The server, a CDN or another plugin already sends this header, so this plugin does not. It cannot override it.', 'shawesome-security-headers' )
						: ( $network
							? __( 'All sites of this network share the host, so this header is set in the network admin.', 'shawesome-security-headers' )
							: __( 'All sites of this network share the host, so this header is set on the main site.', 'shawesome-security-headers' ) )
				);
				?>
			</p>
			<?php if ( $result['conflict'] ) : ?>
				<div class="notice notice-warning inline"><p><?php esc_html_e( 'Sent more than once with different values. Browsers may ignore the header; keep only one.', 'shawesome-security-headers' ); ?></p></div>
			<?php endif; ?>
		</div>
	</div>
	<?php
}

/**
 * Render the row of a header. Status, description and warning are rendered for
 * every value and only those of the selected value are shown; admin.js switches
 * them when the selection changes. Planned headers have no data-recommended, so
 * the reset button leaves them alone.
 *
 * On a site, values below the network minimum are disabled. In the network
 * admin, the row sets the minimum: values of rank 0 are left out, the empty
 * value means no minimum (except for headers the network sets for all sites).
 *
 * @param string    $key     Setting key.
 * @param string    $current Current value.
 * @param string    $minimum Network minimum on a site, '' for none.
 * @param bool      $network Whether the row sets the network value.
 * @param bool|null $files   Whether the header is sent on static files too, null for no switch.
 */
function shawesome_sh_render_row( $key, $current, $minimum = '', $network = false, $files = null ) {
	$header      = shawesome_sh_headers()[ $key ];
	$texts       = shawesome_sh_header_texts()[ $key ];
	$values      = array_map( 'strval', array_keys( $header['values'] ) );
	$recommended = $header['recommended'];
	$id          = 'shawesome-sh-' . str_replace( '_', '-', $key );

	// In a subdirectory network, headers for the whole host are a value, not a minimum.
	$value_for_all = $network && 'host' === $header['scope'] && ! is_subdomain_install();

	if ( $value_for_all ) {
		$texts['note'] = __( 'All sites under the domain of the network share the host, so this value is used for each of them.', 'shawesome-security-headers' );
	} elseif ( $network ) {
		$values = array_filter(
			$values,
			function ( $value ) use ( $header ) {
				return '' === $value || $header['values'][ $value ] > 0;
			}
		);

		$texts['values'][''] = array(
			'label' => __( 'No minimum', 'shawesome-security-headers' ),
			'desc'  => __( 'Each site chooses its own value, including no header.', 'shawesome-security-headers' ),
		);
	}

	// The reset button must not pick a value below the minimum.
	$reset = shawesome_sh_meets_minimum( $key, $recommended, $minimum ) ? $recommended : $minimum;
	?>
	<div class="shawesome-sh-row"<?php echo '' !== $header['default'] ? ' data-recommended="' . esc_attr( $reset ) . '"' : ''; ?>>
		<div class="shawesome-sh-about">
			<span><label for="<?php echo esc_attr( $id ); ?>"><code><?php echo esc_html( $header['header'] ); ?></code></label><?php shawesome_sh_render_opt_in_mark( $key ); ?></span>
			<span class="shawesome-sh-short"><?php echo esc_html( $texts['short'] ); ?></span>
			<?php foreach ( $values as $value ) : ?>
				<?php
				$status = shawesome_sh_value_status( $value, $recommended, $texts['values'][ $value ] );
				if ( '' === $value && $network && ! $value_for_all ) {
					$status['text'] = $texts['values']['']['label'];
				}
				?>
				<span class="shawesome-sh-status <?php echo esc_attr( $status['class'] ); ?>" data-value="<?php echo esc_attr( $value ); ?>" <?php echo $value === $current ? '' : 'hidden'; ?>><?php echo esc_html( $status['text'] ); ?></span>
			<?php endforeach; ?>
		</div>
		<div class="shawesome-sh-control">
			<select name="<?php echo esc_attr( $key ); ?>" id="<?php echo esc_attr( $id ); ?>">
				<?php foreach ( $values as $value ) : ?>
					<option value="<?php echo esc_attr( $value ); ?>" <?php selected( $current, $value ); ?> <?php disabled( ! shawesome_sh_meets_minimum( $key, $value, $minimum ) ); ?>><?php echo esc_html( shawesome_sh_option_text( $value, $recommended, $texts['values'][ $value ] ) ); ?></option>
				<?php endforeach; ?>
			</select>
			<?php foreach ( $values as $value ) : ?>
				<?php $option = $texts['values'][ $value ]; ?>
				<div class="shawesome-sh-value" data-value="<?php echo esc_attr( $value ); ?>" <?php echo $value === $current ? '' : 'hidden'; ?>>
					<p><?php echo esc_html( $option['desc'] ); ?></p>
					<?php if ( ! empty( $option['warn'] ) ) : ?>
						<div class="notice inline <?php echo empty( $option['danger'] ) ? 'notice-warning' : 'notice-error'; ?>"><p><?php echo esc_html( $option['warn'] ); ?></p></div>
					<?php endif; ?>
				</div>
			<?php endforeach; ?>
			<?php if ( '' !== $minimum ) : ?>
				<p class="shawesome-sh-note">
					<?php
					/* translators: %s: value set as minimum by the network */
					echo esc_html( sprintf( __( 'Network minimum: %s. Weaker values are not available.', 'shawesome-security-headers' ), $minimum ) );
					?>
				</p>
			<?php endif; ?>
			<?php if ( null !== $files ) : ?>
				<input type="hidden" name="static_shown[]" value="<?php echo esc_attr( $key ); ?>">
				<label class="shawesome-sh-static">
					<input type="checkbox" name="static[]" value="<?php echo esc_attr( $key ); ?>" data-static data-label="<?php esc_attr_e( 'Also for static files', 'shawesome-security-headers' ); ?>" <?php checked( $files ); ?>>
					<?php esc_html_e( 'Also for static files', 'shawesome-security-headers' ); ?>
					<span class="shawesome-sh-muted">
						<?php
						echo esc_html(
							is_multisite()
								? __( '(server configuration; in a network, the main site decides for all sites)', 'shawesome-security-headers' )
								: __( '(server configuration for uploads, scripts and styles)', 'shawesome-security-headers' )
						);
						?>
					</span>
				</label>
			<?php endif; ?>
			<?php if ( ! empty( $texts['note'] ) ) : ?>
				<p class="shawesome-sh-note"><?php echo esc_html( $texts['note'] ); ?></p>
			<?php endif; ?>
			<details class="shawesome-sh-compare">
				<summary>
					<span class="shawesome-sh-compare-show">
						<?php
						/* translators: %d: number of values */
						printf( esc_html__( 'Compare all %d values', 'shawesome-security-headers' ), count( $values ) );
						?>
					</span>
					<span class="shawesome-sh-compare-hide"><?php esc_html_e( 'Hide comparison', 'shawesome-security-headers' ); ?></span>
				</summary>
				<table>
					<?php foreach ( $values as $value ) : ?>
						<?php $selected = $value === $current; ?>
						<tr class="<?php echo $selected ? 'is-selected' : ''; ?>" data-compare="<?php echo esc_attr( $value ); ?>">
							<td><button type="button" aria-pressed="<?php echo $selected ? 'true' : 'false'; ?>" <?php disabled( ! shawesome_sh_meets_minimum( $key, $value, $minimum ) ); ?>><code><?php echo esc_html( '' === $value ? $texts['values'][ $value ]['label'] : $value ); ?></code></button></td>
							<td><?php echo esc_html( $texts['values'][ $value ]['desc'] ); ?></td>
						</tr>
					<?php endforeach; ?>
				</table>
			</details>
		</div>
	</div>
	<?php
}

/**
 * Render a warning when Strict-Transport-Security of the main site applies to
 * other sites of the network: with includeSubDomains in a subdomain network,
 * and with any value in a subdirectory network where the main site sets it
 * for the shared host (the plugin is not active for the whole network, see
 * shawesome_sh_locked_keys()).
 *
 * @param string $value Value of Strict-Transport-Security on the main site.
 */
function shawesome_sh_render_subdomains_warning( $value ) {
	if ( ! is_multisite() || ! is_main_site() || '' === $value ) {
		return;
	}

	if ( is_subdomain_install() && false !== stripos( $value, 'includeSubDomains' ) ) {
		printf( '<div class="notice notice-warning inline"><p>%s</p></div>', esc_html__( 'Strict-Transport-Security with includeSubDomains on the main site also applies to every site of this network with a subdomain. Sites without HTTPS can no longer be reached.', 'shawesome-security-headers' ) );
	} elseif ( shawesome_sh_shares_network_host() && ! shawesome_sh_network_active() ) {
		printf( '<div class="notice notice-warning inline"><p>%s</p></div>', esc_html__( 'All sites under the domain of the network share the host of the main site, so its Strict-Transport-Security applies to all of them. Sites without HTTPS can no longer be reached.', 'shawesome-security-headers' ) );
	}
}

/**
 * Render a notice for users who manage the network when the network stored
 * minimums or a network policy that do not apply, as the plugin is not
 * active for the whole network (see shawesome_sh_network_active()).
 */
function shawesome_sh_render_network_off_notice() {
	if ( ! is_multisite() || shawesome_sh_network_active() || ! current_user_can( 'manage_network_options' ) ) {
		return;
	}

	$minimums = array_filter( (array) get_site_option( SHAWESOME_SH_NETWORK_OPTION, array() ) );
	$policy   = (array) get_site_option( SHAWESOME_SH_CSP_NETWORK_OPTION, array() );

	if ( $minimums || ! empty( $policy['mode'] ) ) {
		printf( '<div class="notice notice-warning"><p>%s</p></div>', esc_html__( 'The network minimums and the network policy saved before do not apply, as the plugin is not active for the whole network. Activate it for the whole network to use them again.', 'shawesome-security-headers' ) );
	}
}

/**
 * Tabs of the page, by slug.
 *
 * @return array<string, string> Slug => label.
 */
function shawesome_sh_tabs() {
	return array(
		'overview' => __( 'Overview', 'shawesome-security-headers' ),
		'headers'  => __( 'Headers', 'shawesome-security-headers' ),
		'csp'      => __( 'Content Security Policy', 'shawesome-security-headers' ),
		'reports'  => __( 'Reports', 'shawesome-security-headers' ),
		'settings' => __( 'Settings', 'shawesome-security-headers' ),
		'faq'      => __( 'FAQ', 'shawesome-security-headers' ),
	);
}

/**
 * Render the title of the page, as in the other shawesome plugins: the name
 * of the plugin and its version.
 */
function shawesome_sh_render_title() {
	?>
	<?php /* Same text as the plugin name in the header, so it shares its translation. */ ?>
	<h1><?php esc_html_e( 'shawesome Security Headers – Per-Site Headers for Single Sites and Multisite', 'shawesome-security-headers' ); ?></h1>
	<p class="shawesome-sh-version">
		<?php
		/* translators: %s: version number of the plugin */
		echo esc_html( sprintf( __( 'Version %s', 'shawesome-security-headers' ), SHAWESOME_SH_VERSION ) );
		?>
	</p>
	<p class="shawesome-sh-intro"><?php esc_html_e( 'Applies to the frontend only. Admin, login and REST API stay as they are.', 'shawesome-security-headers' ); ?></p>
	<hr class="wp-header-end">
	<?php
}

/**
 * Render the page of the site.
 */
function shawesome_sh_render_page() {
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}

	$tabs = shawesome_sh_tabs();
	// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only.
	$tab = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : '';
	if ( ! isset( $tabs[ $tab ] ) ) {
		$tab = 'overview';
	}
	?>
	<div class="wrap shawesome-sh">
		<?php shawesome_sh_render_title(); ?>

		<nav class="nav-tab-wrapper">
			<?php
			foreach ( $tabs as $slug => $label ) {
				printf(
					'<a href="%s" class="%s"%s>%s</a>',
					esc_url( shawesome_sh_page_url( 'overview' === $slug ? array() : array( 'tab' => $slug ) ) ),
					esc_attr( $slug === $tab ? 'nav-tab nav-tab-active' : 'nav-tab' ),
					$slug === $tab ? ' aria-current="page"' : '', // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- fixed string.
					esc_html( $label )
				);
			}
			?>
		</nav>

		<?php
		shawesome_sh_render_notice();
		shawesome_sh_render_network_off_notice();

		if ( 'headers' === $tab ) {
			shawesome_sh_render_headers();
		} elseif ( 'csp' === $tab ) {
			shawesome_sh_render_csp();
		} elseif ( 'reports' === $tab ) {
			shawesome_sh_render_reports( get_current_blog_id() );
		} elseif ( 'settings' === $tab ) {
			shawesome_sh_render_preferences();
		} elseif ( 'faq' === $tab ) {
			shawesome_sh_render_faq();
		} else {
			shawesome_sh_render_overview();
		}
		?>
	</div>
	<?php
}

/**
 * Rating of a header with its value.
 *
 * @param string                                               $key    Setting key.
 * @param array{status: string, value: string, conflict: bool} $result Evaluation of the header.
 * @return array{class: string, text: string}
 */
function shawesome_sh_rating( $key, $result ) {
	if ( 'missing' === $result['status'] ) {
		return array(
			'class' => 'is-missing',
			'text'  => __( 'Missing', 'shawesome-security-headers' ),
		);
	}

	if ( 'dropped' === $result['status'] ) {
		return array(
			'class' => 'is-danger',
			'text'  => __( 'Does not arrive', 'shawesome-security-headers' ),
		);
	}

	if ( $result['conflict'] ) {
		return array(
			'class' => 'is-danger',
			'text'  => __( 'Conflicting values', 'shawesome-security-headers' ),
		);
	}

	$texts = shawesome_sh_header_texts()[ $key ]['values'];

	return shawesome_sh_value_status( $result['value'], shawesome_sh_headers()[ $key ]['recommended'], isset( $texts[ $result['value'] ] ) ? $texts[ $result['value'] ] : array() );
}

/**
 * Evaluation of the headers on static files, for the headers marked as static.
 *
 * @param array<string, mixed> $probe Result of shawesome_sh_get_probe().
 * @return array<string, array{status: string, value: string, conflict: bool}> By setting key.
 */
function shawesome_sh_evaluate_static( $probe ) {
	$found  = isset( $probe['static']['headers'] ) ? $probe['static']['headers'] : array();
	$result = array();

	foreach ( wp_list_filter( shawesome_sh_headers(), array( 'static' => true ) ) as $key => $header ) {
		$values         = empty( $found[ $header['header'] ] ) ? array() : array_unique( $found[ $header['header'] ] );
		$result[ $key ] = array(
			'status'   => $values ? 'external' : 'missing',
			'value'    => implode( ', ', $values ),
			'conflict' => count( $values ) > 1,
		);
	}

	return $result;
}

/**
 * Server configuration that sends headers, for Apache (.htaccess) and Nginx.
 *
 * On pages, a policy whose value differs on the embed template (without
 * frame-ancestors, see shawesome_sh_csp_headers()) gets a line for each, and
 * headers left out there (see shawesome_sh_off_on_embed()) skip it: the
 * embed template is made to be framed by other sites.
 *
 * Values are in double quotes, so double quotes and backslashes in them are
 * escaped (Reporting-Endpoints quotes its addresses); for Apache also "%",
 * which mod_headers reads as the start of a format. Sources cannot contain
 * line breaks or "$" (see shawesome_sh_csp_valid_source()).
 *
 * @param array<string, string> $headers Header name => value.
 * @param bool                  $files   Only for static files.
 * @return array{apache: string, nginx: string}
 */
function shawesome_sh_snippets( $headers, $files ) {
	$apache = array();
	$nginx  = array();
	$embed  = $files ? array() : array_intersect_key( array_diff_assoc( shawesome_sh_csp_server_headers( true ), $headers ), $headers );
	$skip   = '%{THE_REQUEST} !~ m#^\\S+ \\S*(/(wp-admin|wp-login\\.php|wp-json)([/?\\s]|$)|[?&]rest_route=)#';
	$embeds = 'm#^\\S+ \\S*(/embed/?|[?&]embed=true)([?&\\s]|$)#';
	$nquote = function ( $value ) {
		return '"' . str_replace( array( '\\', '"' ), array( '\\\\', '\\"' ), $value ) . '"';
	};
	$quote  = function ( $value ) use ( $nquote ) {
		return str_replace( '%', '%%', $nquote( $value ) );
	};

	foreach ( $headers as $name => $value ) {
		if ( $files ) {
			$apache[] = "\t\tHeader always set " . $name . ' ' . $quote( $value );
		} elseif ( isset( $embed[ $name ] ) || shawesome_sh_off_on_embed( $name ) ) {
			$apache[] = "\tHeader always set " . $name . ' ' . $quote( $value ) . ' "expr=' . $skip . ' && %{THE_REQUEST} !~ ' . $embeds . '"';
		} else {
			$apache[] = "\tHeader always set " . $name . ' ' . $quote( $value ) . ' "expr=' . $skip . '"';
		}

		if ( isset( $embed[ $name ] ) ) {
			$apache[] = "\tHeader always set " . $name . ' ' . $quote( $embed[ $name ] ) . ' "expr=' . $skip . ' && %{THE_REQUEST} =~ ' . $embeds . '"';
		}

		$nginx[] = 'add_header ' . $name . ' ' . $nquote( $value ) . ' always;';

		if ( ! $files && shawesome_sh_off_on_embed( $name ) ) {
			$nginx[] = '# Not for the embed template (location ~ /embed/?$): ' . $name;
		}
	}

	foreach ( $embed as $name => $value ) {
		$nginx[] = '# For the embed template (location ~ /embed/?$) instead: add_header ' . $name . ' ' . $nquote( $value ) . ' always;';
	}

	if ( $files ) {
		return array(
			'apache' => "# shawesome Security Headers - static files\n<IfModule mod_headers.c>\n\t<FilesMatch \"\\.(css|js|jpe?g|png|gif|webp|avif|svg|ico|pdf|woff2?)$\">\n" . implode( "\n", $apache ) . "\n\t</FilesMatch>\n</IfModule>",
			'nginx'  => "# shawesome Security Headers - static files, in the location block for them\n" . implode( "\n", $nginx ),
		);
	}

	// The .htaccess applies to every request; admin, login and REST API keep
	// their own headers, as with the plugin. The condition reads the original
	// request line, which survives the internal rewrite to index.php
	// (Apache 2.4.10 or later).
	return array(
		'apache' => "# shawesome Security Headers - when a page cache or the server drops them, not for wp-admin, wp-login.php and the REST API\n<IfModule mod_headers.c>\n" . implode( "\n", $apache ) . "\n</IfModule>",
		'nginx'  => "# shawesome Security Headers - when a page cache or the server drops them, in the location block for the front end (not wp-admin, wp-login.php, wp-json)\n" . implode( "\n", $nginx ),
	);
}

/**
 * Headers the server configuration should send, by target: "pages" for the
 * plugin's headers that do not arrive (with the policies when one of them
 * does not arrive, see shawesome_sh_csp_found()), "static" for headers missing on static
 * files (only after a successful check of them), with the value set on the
 * site; headers the site does not send, or not on static files, are left out.
 *
 * @return array{pages: array<string, string>, static: array<string, string>} Header name => value.
 */
function shawesome_sh_server_headers() {
	$headers   = shawesome_sh_headers();
	$probe     = shawesome_sh_get_probe();
	$results   = shawesome_sh_site_evaluation();
	$effective = shawesome_sh_site_effective();
	$off       = shawesome_sh_get_settings()['static_off'];
	$server    = array(
		'pages'  => array(),
		'static' => array(),
	);

	foreach ( wp_list_filter( $results, array( 'status' => 'dropped' ) ) as $key => $result ) {
		$server['pages'][ $headers[ $key ]['header'] ] = $result['value'];
	}

	if ( isset( $probe['csp'] ) && in_array( false, (array) $probe['csp'], true ) ) {
		$server['pages'] += shawesome_sh_csp_server_headers( false );
	}

	if ( ! empty( $probe['static']['time'] ) ) {
		foreach ( wp_list_filter( shawesome_sh_evaluate_static( $probe ), array( 'status' => 'missing' ) ) as $key => $result ) {
			if ( in_array( $key, shawesome_sh_static_keys(), true ) && ! in_array( $key, $off, true ) && '' !== $effective[ $key ]['value'] ) {
				$server['static'][ $headers[ $key ]['header'] ] = $effective[ $key ]['value'];
			}
		}
	}

	return $server;
}

/**
 * Render server configuration with a tab per server, a copy button and, for
 * Apache, the button that writes it to the .htaccess. Without JavaScript both
 * servers are shown.
 *
 * @param array{apache: string, nginx: string} $snippets Result of shawesome_sh_snippets().
 * @param string                               $target   "pages" or "static", see includes/htaccess.php.
 */
function shawesome_sh_render_snippets( $snippets, $target ) {
	$labels = array(
		'apache' => __( '.htaccess (Apache)', 'shawesome-security-headers' ),
		'nginx'  => __( 'Nginx', 'shawesome-security-headers' ),
	);
	?>
	<div class="shawesome-sh-snippet" data-tabs>
		<div class="shawesome-sh-snippet__bar hide-if-no-js">
			<?php foreach ( $labels as $server => $label ) : ?>
				<button type="button" data-tab="<?php echo esc_attr( $server ); ?>" aria-pressed="<?php echo 'apache' === $server ? 'true' : 'false'; ?>"><?php echo esc_html( $label ); ?></button>
			<?php endforeach; ?>
			<button type="button" class="shawesome-sh-snippet__copy" data-copy aria-label="<?php echo esc_attr( 'static' === $target ? __( 'Copy the configuration for static files', 'shawesome-security-headers' ) : __( 'Copy the configuration for pages', 'shawesome-security-headers' ) ); ?>" data-copied="<?php esc_attr_e( 'Copied', 'shawesome-security-headers' ); ?>" data-failed="<?php esc_attr_e( 'Copy failed', 'shawesome-security-headers' ); ?>"><?php esc_html_e( 'Copy', 'shawesome-security-headers' ); ?></button>
			<span class="shawesome-sh-snippet__status" role="status"></span>
		</div>
		<?php foreach ( $snippets as $server => $snippet ) : ?>
			<div data-panel="<?php echo esc_attr( $server ); ?>">
				<pre><code><?php echo esc_html( $snippet ); ?></code></pre>
				<?php
				if ( 'apache' === $server ) {
					shawesome_sh_render_htaccess_button( $target );
				}
				?>
			</div>
		<?php endforeach; ?>
	</div>
	<?php
}

/**
 * Render a rating as a chip.
 *
 * @param array{class: string, text: string} $rating Result of shawesome_sh_rating().
 */
function shawesome_sh_render_rating( $rating ) {
	printf( '<span class="shawesome-sh-rating %s">%s</span>', esc_attr( $rating['class'] ), esc_html( $rating['text'] ) );
}

/**
 * Render the heading of a section with a description next to it.
 *
 * @param string $title Heading.
 * @param string $desc  Description.
 */
function shawesome_sh_render_section_head( $title, $desc ) {
	?>
	<div class="shawesome-sh-section-head">
		<h2><?php echo esc_html( $title ); ?></h2>
		<span><?php echo esc_html( $desc ); ?></span>
	</div>
	<?php
}

/**
 * Render a table of headers with value, source and rating.
 *
 * @param array<string, array{status: string, value: string, conflict: bool, network?: bool}> $results By setting key.
 * @param string                                                                              $source Label of external headers.
 */
function shawesome_sh_render_table( $results, $source ) {
	$sources = array(
		'external' => $source,
		'plugin'   => __( 'This plugin', 'shawesome-security-headers' ),
		'dropped'  => __( 'This plugin', 'shawesome-security-headers' ),
		'missing'  => __( 'Missing', 'shawesome-security-headers' ),
		'network'  => __( 'Network minimum', 'shawesome-security-headers' ),
	);
	?>
	<table class="shawesome-sh-table">
		<thead>
			<tr>
				<th scope="col"><?php esc_html_e( 'Header', 'shawesome-security-headers' ); ?></th>
				<th scope="col"><?php esc_html_e( 'Value', 'shawesome-security-headers' ); ?></th>
				<th scope="col" class="shawesome-sh-table__source"><?php esc_html_e( 'Source', 'shawesome-security-headers' ); ?></th>
				<th scope="col" class="shawesome-sh-table__rating"><?php esc_html_e( 'Rating', 'shawesome-security-headers' ); ?></th>
			</tr>
		</thead>
		<tbody>
			<?php foreach ( $results as $key => $result ) : ?>
				<?php $rating = shawesome_sh_rating( $key, $result ); ?>
				<tr class="<?php echo esc_attr( in_array( $rating['class'], array( 'is-missing', 'is-danger' ), true ) ? 'is-attention' : '' ); ?>">
					<td><code class="shawesome-sh-strong"><?php echo esc_html( shawesome_sh_headers()[ $key ]['header'] ); ?></code></td>
					<td><code><?php echo esc_html( '' === $result['value'] ? '—' : $result['value'] ); ?></code></td>
					<td><span class="shawesome-sh-source<?php echo 'missing' === $result['status'] ? ' is-missing' : ''; ?>"><?php echo esc_html( $sources[ empty( $result['network'] ) ? $result['status'] : 'network' ] ); ?></span></td>
					<td><?php shawesome_sh_render_rating( $rating ); ?></td>
				</tr>
			<?php endforeach; ?>
		</tbody>
	</table>
	<?php
}

/**
 * Render the summary of the Content Security Policy on the Overview tab.
 */
function shawesome_sh_render_csp_summary() {
	$csp     = shawesome_sh_get_csp();
	$modes   = shawesome_sh_csp_mode_texts();
	$reports = shawesome_sh_get_reports(
		get_current_blog_id(),
		array(
			'policy'    => '',
			'directive' => '',
			'days'      => 0,
			'search'    => '',
		)
	);
	$recent  = array_filter(
		$reports,
		function ( $report ) {
			return strtotime( $report->last_seen . ' UTC' ) >= time() - 7 * DAY_IN_SECONDS;
		}
	);
	$scripts = '' === $csp['directives']['script-src'] ? $csp['directives']['default-src'] : $csp['directives']['script-src'];
	$rows    = array(
		__( 'Policy of this site', 'shawesome-security-headers' ) => $modes[ $csp['mode'] ]['label'],
	);

	if ( shawesome_sh_network_active() ) {
		$rows[ __( 'Policy of the network', 'shawesome-security-headers' ) ] = $modes[ shawesome_sh_get_csp_network()['mode'] ]['label'];
	}

	$rows[ __( 'Directives', 'shawesome-security-headers' ) ]                    = number_format_i18n( count( array_filter( $csp['directives'] ) ) );
	$rows[ __( 'Open violations', 'shawesome-security-headers' ) ]               = number_format_i18n( count( shawesome_sh_open_reports( $reports, $csp['directives'] ) ) );
	$rows[ __( 'Violations in the last 7 days', 'shawesome-security-headers' ) ] = number_format_i18n( count( $recent ) );

	shawesome_sh_render_section_head( __( 'Content Security Policy', 'shawesome-security-headers' ), __( 'Which content browsers may load on the pages.', 'shawesome-security-headers' ) );
	shawesome_sh_render_csp_arrival();
	?>
	<table class="shawesome-sh-table">
		<tbody>
			<?php foreach ( $rows as $label => $value ) : ?>
				<tr>
					<th scope="row"><?php echo esc_html( $label ); ?></th>
					<td><?php echo esc_html( $value ); ?></td>
				</tr>
			<?php endforeach; ?>
		</tbody>
	</table>
	<?php if ( '' !== $csp['mode'] && false !== strpos( $scripts, "'unsafe-inline'" ) ) : ?>
		<p class="shawesome-sh-muted"><?php esc_html_e( "script-src contains 'unsafe-inline', so the policy only partly protects against cross-site scripting.", 'shawesome-security-headers' ); ?></p>
	<?php endif; ?>
	<p><a class="button" href="<?php echo esc_url( shawesome_sh_page_url( array( 'tab' => 'csp' ) ) ); ?>"><?php esc_html_e( 'Change the policy', 'shawesome-security-headers' ); ?></a></p>
	<?php
}

/**
 * Render the Overview tab: the headers on pages and static files, from the
 * last check, the settings and the network, and the Content Security Policy.
 */
function shawesome_sh_render_overview() {
	$headers = shawesome_sh_headers();
	$probe   = shawesome_sh_get_probe();
	$results = shawesome_sh_site_evaluation();
	$static  = shawesome_sh_evaluate_static( $probe );
	$server  = shawesome_sh_server_headers();
	$format  = get_option( 'date_format' ) . ' ' . get_option( 'time_format' );
	$texts   = shawesome_sh_probe_texts();
	$ratings = array();

	foreach ( $results as $key => $result ) {
		$ratings[] = shawesome_sh_rating( $key, $result )['class'];
	}

	$deprecated = array();
	foreach ( array( 'pages', 'static' ) as $target ) {
		if ( isset( $probe[ $target ]['headers'] ) ) {
			$deprecated += array_intersect_key( $probe[ $target ]['headers'], array_flip( shawesome_sh_deprecated_headers() ) );
		}
	}

	$counts = array(
		/* translators: %d: number of headers */
		'is-recommended' => __( '%d Recommended', 'shawesome-security-headers' ),
		/* translators: %d: number of headers */
		'is-custom'      => __( '%d Custom', 'shawesome-security-headers' ),
		/* translators: %d: number of headers */
		'is-danger'      => __( '%d Risky', 'shawesome-security-headers' ),
		/* translators: %d: number of headers */
		'is-missing'     => __( '%d Missing', 'shawesome-security-headers' ),
	);
	$tally  = array_count_values( $ratings );
	?>
	<div class="shawesome-sh-summary">
		<div class="shawesome-sh-summary__main">
			<h2>
				<?php
				/* translators: 1: number of headers on recommended values, 2: number of all headers */
				echo esc_html( sprintf( __( '%1$d of %2$d headers on recommended values', 'shawesome-security-headers' ), isset( $tally['is-recommended'] ) ? $tally['is-recommended'] : 0, count( $headers ) ) );
				?>
			</h2>
			<div class="shawesome-sh-summary__counts">
				<?php
				foreach ( $counts as $class => $text ) {
					if ( ! empty( $tally[ $class ] ) ) {
						shawesome_sh_render_rating(
							array(
								'class' => $class,
								'text'  => sprintf( $text, $tally[ $class ] ),
							)
						);
					}
				}
				if ( $deprecated ) {
					shawesome_sh_render_rating(
						array(
							'class' => 'is-deprecated',
							/* translators: %d: number of deprecated headers */
							'text'  => sprintf( __( '%d Deprecated', 'shawesome-security-headers' ), count( $deprecated ) ),
						)
					);
				}
				?>
			</div>
		</div>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php?action=shawesome_sh_check' ) ); ?>" class="shawesome-sh-summary__check">
			<?php wp_nonce_field( 'shawesome_sh_check' ); ?>
			<span>
				<?php
				echo esc_html(
					empty( $probe['time'] )
						? __( 'Not checked yet.', 'shawesome-security-headers' )
						/* translators: %s: date and time */
						: sprintf( __( 'Last checked: %s', 'shawesome-security-headers' ), wp_date( $format, (int) $probe['time'] ) )
				);
				?>
			</span>
			<?php submit_button( __( 'Check now', 'shawesome-security-headers' ), 'primary', 'submit', false ); ?>
		</form>
	</div>

	<?php foreach ( $texts['targets'] as $target => $label ) : ?>
		<?php if ( ! empty( $probe[ $target ]['error'] ) ) : ?>
			<div class="notice notice-error inline">
				<p>
					<strong><?php echo esc_html( $label ); ?>:</strong>
					<?php echo esc_html( sprintf( $texts['errors'][ $probe[ $target ]['error'] ], $probe[ $target ]['detail'] ) ); ?>
					<?php
					if ( ! empty( $probe[ $target ]['time'] ) ) {
						/* translators: %s: date and time */
						echo esc_html( sprintf( __( 'Showing the result from %s.', 'shawesome-security-headers' ), wp_date( $format, (int) $probe[ $target ]['time'] ) ) );
					}
					?>
				</p>
			</div>
		<?php endif; ?>
	<?php endforeach; ?>

	<?php if ( $server['pages'] ) : ?>
		<div class="notice notice-error inline shawesome-sh-callout">
			<p><strong><?php esc_html_e( 'Page cache or server drops the plugin\'s headers', 'shawesome-security-headers' ); ?></strong></p>
			<p><?php esc_html_e( 'The plugin sends these headers, but visitors do not get them, e.g. because a page cache stores pages without them. Clear the cache, or add the headers to the server configuration:', 'shawesome-security-headers' ); ?></p>
			<?php shawesome_sh_render_snippets( shawesome_sh_snippets( $server['pages'], false ), 'pages' ); ?>
		</div>
	<?php endif; ?>

	<?php if ( $server['static'] ) : ?>
		<div class="notice notice-warning inline shawesome-sh-callout">
			<p><strong><?php esc_html_e( 'Headers missing on static files', 'shawesome-security-headers' ); ?></strong></p>
			<p><?php esc_html_e( 'Uploads, scripts and styles are served by the web server without WordPress, so the plugin cannot add headers to them. Add this to the server configuration:', 'shawesome-security-headers' ); ?></p>
			<?php shawesome_sh_render_snippets( shawesome_sh_snippets( $server['static'], true ), 'static' ); ?>
		</div>
	<?php endif; ?>

	<?php foreach ( array( 'pages', 'static' ) as $target ) : ?>
		<?php $lines = in_array( $target, shawesome_sh_htaccess_targets( true ), true ) ? shawesome_sh_htaccess_lines( $target ) : array(); ?>
		<?php if ( $lines ) : ?>
			<details class="notice notice-info inline shawesome-sh-callout shawesome-sh-collapse">
				<summary><strong><?php echo esc_html( 'static' === $target ? __( 'Headers for static files in the .htaccess', 'shawesome-security-headers' ) : __( 'Headers for pages in the .htaccess', 'shawesome-security-headers' ) ); ?></strong></summary>
				<pre class="shawesome-sh-preview"><code><?php echo esc_html( implode( "\n", $lines ) ); ?></code></pre>
				<?php shawesome_sh_render_htaccess_button( $target, true ); ?>
			</details>
		<?php endif; ?>
	<?php endforeach; ?>

	<?php
	/* translators: %s: address of the front page */
	shawesome_sh_render_section_head( $texts['targets']['pages'], sprintf( __( 'Delivered by WordPress, checked on %s', 'shawesome-security-headers' ), home_url( '/' ) ) );
	shawesome_sh_render_table( $results, __( 'Set externally', 'shawesome-security-headers' ) );
	?>
	<p><a class="button" href="<?php echo esc_url( shawesome_sh_page_url( array( 'tab' => 'headers' ) ) ); ?>"><?php esc_html_e( 'Change the headers', 'shawesome-security-headers' ); ?></a></p>

	<?php
	/* translators: %s: address of a file of the plugin */
	shawesome_sh_render_section_head( $texts['targets']['static'], sprintf( __( 'Served by the web server, checked on %s', 'shawesome-security-headers' ), shawesome_sh_static_url() ) );
	if ( empty( $probe['static']['time'] ) ) {
		echo '<p>' . esc_html__( 'Not checked yet.', 'shawesome-security-headers' ) . '</p>';
	} else {
		shawesome_sh_render_table( $static, __( 'Web server', 'shawesome-security-headers' ) );
	}

	shawesome_sh_render_csp_summary();
	?>

	<?php if ( $deprecated ) : ?>
		<?php shawesome_sh_render_section_head( __( 'Deprecated headers', 'shawesome-security-headers' ), __( 'Found on the site. The plugin never sends these.', 'shawesome-security-headers' ) ); ?>
		<div class="shawesome-sh-card">
			<?php foreach ( $deprecated as $name => $values ) : ?>
				<div class="shawesome-sh-deprecated">
					<div>
						<code class="shawesome-sh-strong"><?php echo esc_html( $name . ': ' . implode( ', ', $values ) ); ?></code>
						<?php
						shawesome_sh_render_rating(
							array(
								'class' => 'is-deprecated',
								'text'  => __( 'Deprecated', 'shawesome-security-headers' ),
							)
						);
						?>
					</div>
					<span><?php echo esc_html( shawesome_sh_deprecated_texts()[ $name ] ); ?></span>
				</div>
			<?php endforeach; ?>
		</div>
	<?php endif; ?>
	<?php
}

/**
 * Render the Headers tab: the form with a row per header. Headers set
 * externally are read-only.
 */
function shawesome_sh_render_headers() {
	$settings = shawesome_sh_get_settings();
	$network  = shawesome_sh_get_network_settings();
	$locked   = shawesome_sh_locked_keys();
	$headers  = shawesome_sh_headers();
	$results  = shawesome_sh_site_evaluation();
	?>
	<p><?php esc_html_e( 'Choose a value per header. Headers the server already sends are shown read-only; the plugin only fills gaps.', 'shawesome-security-headers' ); ?></p>

	<?php shawesome_sh_render_subdomains_warning( shawesome_sh_effective_settings( $settings, $network, $locked )['strict_transport']['value'] ); ?>

	<form class="shawesome-sh-form shawesome-sh-columns" method="post" action="<?php echo esc_url( admin_url( 'admin-post.php?action=shawesome_sh_save' ) ); ?>">
		<?php wp_nonce_field( 'shawesome_sh_save' ); ?>

		<div>
			<div class="shawesome-sh-card">
				<?php
				foreach ( array_keys( $headers ) as $key ) {
					if ( 'external' === $results[ $key ]['status'] ) {
						shawesome_sh_render_readonly_row( $key, $results[ $key ] );
					} elseif ( in_array( $key, $locked, true ) ) {
						shawesome_sh_render_readonly_row( $key, array_merge( $results[ $key ], array( 'value' => $network[ $key ] ) ) );
					} else {
						$current = shawesome_sh_meets_minimum( $key, $settings[ $key ], $network[ $key ] ) ? $settings[ $key ] : $network[ $key ];
						$files   = in_array( $key, shawesome_sh_static_keys(), true ) ? ! in_array( $key, $settings['static_off'], true ) : null;
						shawesome_sh_render_row( $key, $current, $network[ $key ], false, $files );
					}
				}
				?>
			</div>
			<?php shawesome_sh_render_opt_in_note( __( 'These headers can lock visitors out or break embedded content, so they start without a header. Turn them on one at a time and check the site afterwards.', 'shawesome-security-headers' ) ); ?>

			<p class="submit">
				<button type="button" class="button hide-if-no-js shawesome-sh-reset"><?php esc_html_e( 'Reset to recommended', 'shawesome-security-headers' ); ?></button>
			</p>
		</div>

		<aside class="shawesome-sh-box shawesome-sh-sticky">
			<h2><?php esc_html_e( 'Before you save', 'shawesome-security-headers' ); ?></h2>
			<div class="shawesome-sh-box-body">
				<p><?php esc_html_e( 'Headers change how browsers treat the site. A wrong value can break embedded content, page builders or logins, and some values, such as Strict-Transport-Security, cannot simply be undone.', 'shawesome-security-headers' ); ?></p>
				<p><?php esc_html_e( 'Read the description and warnings of each value and only save what you understand. After saving, the plugin checks the site again.', 'shawesome-security-headers' ); ?></p>
				<?php submit_button( __( 'Save Changes', 'shawesome-security-headers' ), 'primary', 'submit', false ); ?>
			</div>
		</aside>

		<dialog class="shawesome-sh-dialog" aria-labelledby="shawesome-sh-confirm-title">
			<h2 id="shawesome-sh-confirm-title"><?php esc_html_e( 'Save these changes?', 'shawesome-security-headers' ); ?></h2>
			<ul data-changes></ul>
			<p><?php esc_html_e( 'Browsers get the new headers with the next page they load.', 'shawesome-security-headers' ); ?></p>
			<div class="shawesome-sh-dialog__buttons">
				<button type="button" class="button" data-cancel autofocus><?php esc_html_e( 'Cancel', 'shawesome-security-headers' ); ?></button>
				<button type="button" class="button button-primary" data-confirm><?php esc_html_e( 'Save Changes', 'shawesome-security-headers' ); ?></button>
			</div>
		</dialog>
	</form>
	<?php
}

/**
 * Render the FAQ: questions grouped by topic as cards that expand, and a
 * sidebar with help, like the other shawesome plugins. The same questions
 * appear on sites and in the network admin; the questions about networks
 * only in a network.
 */
function shawesome_sh_render_faq() {
	$network = is_network_admin();
	$url     = function ( $tab ) use ( $network ) {
		$args = '' === $tab ? array() : array( 'tab' => $tab );
		return $network ? shawesome_sh_network_page_url( $args ) : shawesome_sh_page_url( $args );
	};
	$check   = array(
		'url'  => $network ? $url( 'sites' ) : $url( '' ),
		'text' => $network ? __( 'Check sites', 'shawesome-security-headers' ) : __( 'Check now on the Overview tab', 'shawesome-security-headers' ),
	);

	$groups = array(
		array(
			'title' => __( 'Headers', 'shawesome-security-headers' ),
			'desc'  => __( 'When a header does not look right', 'shawesome-security-headers' ),
			'items' => array(
				array(
					'id' => 'external',
					'q'  => __( 'A header is shown as "Set externally". Why does the plugin not send it?', 'shawesome-security-headers' ),
					'a'  => __( 'The check found the header in a response without the headers of the plugin, so the server, a CDN or another plugin sends it. A second copy could make browsers ignore the header, so the plugin leaves it to the other source. Change it there.', 'shawesome-security-headers' ),
				),
				array(
					'id'     => 'always-set',
					'q'      => __( 'My server sets a header with "Header always set", and the response has it twice.', 'shawesome-security-headers' ),
					'a'      => __( 'Apache\'s "Header always set" adds the header next to the one from WordPress instead of replacing it. Until the next check finds the header of the server, both arrive. Run the check; afterwards the plugin no longer sends it. "Header set" without "always" replaces the header from WordPress.', 'shawesome-security-headers' ),
					'code'   => "Header always set X-Frame-Options \"DENY\"   # adds a second header\nHeader set X-Frame-Options \"DENY\"          # replaces the header from WordPress",
					'action' => $check,
				),
				array(
					'id'     => 'dropped',
					'q'      => __( 'The overview says the headers of the plugin do not arrive.', 'shawesome-security-headers' ),
					'a'      => __( 'The plugin sends them, but visitors get the page without them, usually from a page cache that stored the page earlier, or from a server that removes headers. Clear the page cache; if they still do not arrive, add the configuration shown on the Overview tab to the server.', 'shawesome-security-headers' ),
					'action' => $check,
				),
				array(
					'id' => 'static',
					'q'  => __( 'Why are headers missing on static files?', 'shawesome-security-headers' ),
					'a'  => __( 'Images, scripts, styles and other files are delivered by the web server without WordPress, so no plugin can add headers to them. The Overview tab shows configuration for Apache and Nginx to copy.', 'shawesome-security-headers' ),
				),
			),
		),
		array(
			'title' => __( 'Network', 'shawesome-security-headers' ),
			'desc'  => __( 'Minimums and shared hosts', 'shawesome-security-headers' ),
			'items' => array(
				array(
					'id' => 'minimum',
					'q'  => __( 'How do network minimums work?', 'shawesome-security-headers' ),
					'a'  => __( 'In the network admin, a minimum per header applies to all sites. Sites can choose stricter values, never weaker ones; weaker values are disabled. Headers set externally on a site are not affected.', 'shawesome-security-headers' ),
				),
				array(
					'id' => 'hsts',
					'q'  => __( 'Why can a site not change Strict-Transport-Security?', 'shawesome-security-headers' ),
					'a'  => __( 'The header applies to a whole host. In a network with subdirectories, the sites under the domain of the network share it, so the value is set in the network admin. Sites with an own domain can choose stricter values.', 'shawesome-security-headers' ),
				),
			),
		),
		array(
			'title' => __( 'Content Security Policy', 'shawesome-security-headers' ),
			'desc'  => __( 'Policy, suggestions and reports', 'shawesome-security-headers' ),
			'items' => array(
				array(
					'id'     => 'csp-start',
					'q'      => __( 'How do I start with a Content Security Policy?', 'shawesome-security-headers' ),
					'a'      => __( 'Choose "Report only". Browsers then report what the policy would block, but block nothing. After some days of normal visits, apply the suggestions the site needs and ignore the rest. Switch to "Enforce" when no open violations are left.', 'shawesome-security-headers' ),
					'action' => array(
						'url'  => $url( 'csp' ),
						'text' => __( 'Open the Content Security Policy', 'shawesome-security-headers' ),
					),
				),
				array(
					'id' => 'unsafe-inline',
					'q'  => __( 'Why does the policy allow \'unsafe-inline\'?', 'shawesome-security-headers' ),
					'a'  => __( 'WordPress and many themes and plugins use inline scripts and styles. Without nonces, which the plugin does not use, a policy without \'unsafe-inline\' blocks them. With it, the policy still limits where scripts and other content are loaded from, but protects against cross-site scripting only to a limited extent.', 'shawesome-security-headers' ),
				),
				array(
					'id'     => 'no-reports',
					'q'      => __( 'I see no reports.', 'shawesome-security-headers' ),
					'a'      => __( 'Reports only arrive while a policy is active and a browser blocks, or would block, something. Some browsers send reports with a delay. Reports from browser extensions and for pages of other hosts are dropped.', 'shawesome-security-headers' ),
					'action' => array(
						'url'  => $url( 'reports' ),
						'text' => __( 'Open the reports', 'shawesome-security-headers' ),
					),
				),
				array(
					'id' => 'fake-reports',
					'q'  => __( 'Can reports be fake?', 'shawesome-security-headers' ),
					'a'  => sprintf(
						/* translators: %s: maximum number of entries */
						__( 'Yes. Browsers send reports without signing in, so anyone can send a report with any origin. Apply only origins you recognize, such as the services the site embeds, and ignore the rest. Each site keeps at most %s entries; reports for new sources beyond that are dropped until old ones expire or are deleted.', 'shawesome-security-headers' ),
						number_format_i18n( SHAWESOME_SH_REPORT_ROWS )
					),
				),
				array(
					'id' => 'privacy',
					'q'  => __( 'What do reports store?', 'shawesome-security-headers' ),
					'a'  => __( 'The directive, the origin of the blocked content (for example https://example.com or inline), up to ten addresses of the own pages it occurred on, without query strings, and when it occurred, summarized with a counter, for 30 days after it last occurred (7 or 90 days on the tab Settings). No IP addresses. A text for the privacy policy is suggested under Settings > Privacy.', 'shawesome-security-headers' ),
				),
			),
		),
		array(
			'title' => __( 'Removal', 'shawesome-security-headers' ),
			'desc'  => __( 'Uninstall', 'shawesome-security-headers' ),
			'items' => array(
				array(
					'id' => 'uninstall',
					'q'  => __( 'What happens on uninstall?', 'shawesome-security-headers' ),
					'a'  => __( 'All settings, policies, check results and reports are deleted, on every site of a network, unless "Keep settings and reports when the plugin is deleted" is on in the settings. The daily check is removed. The block of the plugin in the .htaccess is removed on deactivation; configuration added to the server by hand is not touched.', 'shawesome-security-headers' ),
				),
			),
		),
	);

	if ( ! shawesome_sh_network_active() ) {
		unset( $groups[1] );
	}
	?>
	<div class="shawesome-sh-faq">
		<div class="shawesome-sh-faq__groups">
			<?php foreach ( array_values( $groups ) as $g => $group ) : ?>
				<section class="shawesome-sh-faq__group">
					<header>
						<h2><?php echo esc_html( $group['title'] ); ?></h2>
						<span><?php echo esc_html( $group['desc'] ); ?></span>
					</header>
					<?php foreach ( $group['items'] as $i => $item ) : ?>
						<details class="shawesome-sh-faq__item" id="faq-<?php echo esc_attr( $item['id'] ); ?>"<?php echo 0 === $g && 0 === $i ? ' open' : ''; ?>>
							<summary><span class="shawesome-sh-faq__icon" aria-hidden="true"></span><span class="shawesome-sh-faq__q"><?php echo esc_html( $item['q'] ); ?></span></summary>
							<div class="shawesome-sh-faq__body">
								<p><?php echo esc_html( $item['a'] ); ?></p>
								<?php if ( ! empty( $item['code'] ) ) : ?>
									<code class="shawesome-sh-faq__code"><?php echo esc_html( $item['code'] ); ?></code>
								<?php endif; ?>
								<?php if ( ! empty( $item['action'] ) ) : ?>
									<a href="<?php echo esc_url( $item['action']['url'] ); ?>"><?php echo esc_html( $item['action']['text'] ); ?> &rarr;</a>
								<?php endif; ?>
							</div>
						</details>
					<?php endforeach; ?>
				</section>
			<?php endforeach; ?>
		</div>
		<aside class="shawesome-sh-faq__help">
			<h2><?php esc_html_e( 'Need more help?', 'shawesome-security-headers' ); ?></h2>
			<p><?php esc_html_e( 'Run the check first – it finds most problems with headers automatically.', 'shawesome-security-headers' ); ?></p>
			<a class="button button-primary" href="<?php echo esc_url( $check['url'] ); ?>"><?php echo esc_html( $check['text'] ); ?></a>
		</aside>
	</div>
	<?php
}

/**
 * Add the test "Security headers" to Site Health.
 *
 * @param array<string, array<string, mixed>> $tests Site Health tests.
 * @return array<string, array<string, mixed>>
 */
function shawesome_sh_site_status_tests( $tests ) {
	$tests['direct']['shawesome_sh_headers'] = array(
		'label' => __( 'Security headers', 'shawesome-security-headers' ),
		'test'  => 'shawesome_sh_site_health_test',
	);

	return $tests;
}
add_filter( 'site_status_tests', 'shawesome_sh_site_status_tests' );

/**
 * Site Health test: headers the plugin can send but nobody sends, headers
 * that do not arrive and headers with conflicting values.
 *
 * @return array<string, mixed>
 */
function shawesome_sh_site_health_test() {
	$headers = shawesome_sh_headers();
	$probe   = shawesome_sh_get_probe();
	$found   = array();

	foreach ( shawesome_sh_site_evaluation() as $key => $result ) {
		if ( 'dropped' === $result['status'] || $result['conflict'] || ( 'missing' === $result['status'] && '' !== $headers[ $key ]['default'] ) ) {
			$found[] = $headers[ $key ]['header'] . ' (' . shawesome_sh_rating( $key, $result )['text'] . ')';
		}
	}

	$result = array(
		'label'       => __( 'Security headers are sent', 'shawesome-security-headers' ),
		'status'      => 'good',
		'badge'       => array(
			'label' => __( 'Security', 'shawesome-security-headers' ),
			'color' => 'blue',
		),
		'description' => '<p>' . esc_html__( 'The HTTP security headers of the site arrive as set.', 'shawesome-security-headers' ) . '</p>',
		'actions'     => sprintf( '<p><a href="%s">%s</a></p>', esc_url( shawesome_sh_page_url() ), esc_html__( 'Security Headers', 'shawesome-security-headers' ) ),
		'test'        => 'shawesome_sh_headers',
	);

	if ( empty( $probe['time'] ) ) {
		$result['label']       = __( 'Security headers have not been checked yet', 'shawesome-security-headers' );
		$result['status']      = 'recommended';
		$result['description'] = '<p>' . esc_html__( 'Check which security headers the site sends.', 'shawesome-security-headers' ) . '</p>';
	} elseif ( $found ) {
		$result['label']       = __( 'Some security headers are missing or do not arrive', 'shawesome-security-headers' );
		$result['status']      = 'recommended';
		$result['description'] = '<p>' . esc_html( implode( ', ', $found ) ) . '</p>';
	}

	return $result;
}
