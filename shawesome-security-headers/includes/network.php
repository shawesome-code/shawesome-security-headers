<?php
/**
 * The page in the network admin: minimum rules for all sites and the list of
 * sites with the result of their last check.
 *
 * @package Shawesome_Security_Headers
 */

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

require_once __DIR__ . '/class-shawesome-sh-sites-table.php';

/**
 * URL of the page in the network admin.
 *
 * @param array<string, string|int> $args Query arguments.
 * @return string
 */
function shawesome_sh_network_page_url( $args = array() ) {
	return add_query_arg( $args, network_admin_url( 'admin.php?page=shawesome-security-headers' ) );
}

/**
 * Add the page to the "shawesome" menu of the network admin. The menu is
 * created here unless another shawesome plugin already added it.
 */
function shawesome_sh_network_menu() {
	global $admin_page_hooks;

	$own_menu = empty( $admin_page_hooks['shawesome'] );
	if ( $own_menu ) {
		add_menu_page( 'shawesome', 'shawesome', 'manage_network_options', 'shawesome', '__return_null', shawesome_sh_menu_icon(), 30 );
	}

	$hook = add_submenu_page(
		'shawesome',
		__( 'Security Headers', 'shawesome-security-headers' ),
		__( 'Security Headers', 'shawesome-security-headers' ),
		'manage_network_options',
		'shawesome-security-headers',
		'shawesome_sh_render_network_page'
	);

	// WordPress repeats a new menu as its first entry; the menu has no page of its own.
	if ( $own_menu ) {
		remove_submenu_page( 'shawesome', 'shawesome' );
	}

	add_action( 'load-' . $hook, 'shawesome_sh_load_network_page' );
}
add_action( 'network_admin_menu', 'shawesome_sh_network_menu' );

/**
 * Load the styles and the script, and run the bulk action of the site list.
 */
function shawesome_sh_load_network_page() {
	shawesome_sh_load_page();

	$table = new Shawesome_SH_Sites_Table();
	if ( 'check' !== $table->current_action() ) {
		return;
	}

	check_admin_referer( 'bulk-sites' );
	if ( ! current_user_can( 'manage_network_options' ) ) {
		wp_die( esc_html__( 'Sorry, you are not allowed to manage options for this network.', 'shawesome-security-headers' ), '', array( 'response' => 403 ) );
	}

	$ids     = isset( $_REQUEST['sites'] ) ? array_map( 'absint', (array) wp_unslash( $_REQUEST['sites'] ) ) : array();
	$ids     = array_values(
		array_filter(
			$ids,
			function ( $site_id ) {
				return null !== get_site( $site_id );
			}
		)
	);
	$updated = 'checked';

	// One site is checked at once, several by the cron.
	if ( 1 === count( $ids ) ) {
		switch_to_blog( $ids[0] );
		shawesome_sh_run_probe();
		restore_current_blog();
	} elseif ( $ids ) {
		shawesome_sh_queue_probes( $ids );
		$updated = 'scheduled';
	}

	wp_safe_redirect(
		shawesome_sh_network_page_url(
			array(
				'tab'     => 'sites',
				'updated' => $updated,
			)
		)
	);
	exit;
}

/**
 * Save the network values (posted to admin-post.php?action=shawesome_sh_save_network)
 * and check all sites again, so the result reflects the new values.
 */
function shawesome_sh_save_network() {
	if ( ! current_user_can( 'manage_network_options' ) ) {
		wp_die( esc_html__( 'Sorry, you are not allowed to manage options for this network.', 'shawesome-security-headers' ), '', array( 'response' => 403 ) );
	}
	check_admin_referer( 'shawesome_sh_save_network' );

	$network = shawesome_sh_get_network_settings();

	foreach ( shawesome_sh_headers() as $key => $header ) {
		$posted = isset( $_POST[ $key ] ) ? sanitize_text_field( wp_unslash( $_POST[ $key ] ) ) : null;

		if ( null !== $posted && isset( $header['values'][ $posted ] ) ) {
			$network[ $key ] = $posted;
		}
	}

	update_site_option( SHAWESOME_SH_NETWORK_OPTION, $network );

	// The .htaccess of the network holds headers of the main site, which follow the minimums.
	switch_to_blog( get_main_site_id() );
	shawesome_sh_htaccess_sync();
	restore_current_blog();

	delete_site_option( SHAWESOME_SH_PROBE_OPTION . '_offset' );
	wp_schedule_single_event( time(), SHAWESOME_SH_PROBE_OPTION );

	wp_safe_redirect(
		shawesome_sh_network_page_url(
			array(
				'tab'     => 'minimum',
				'updated' => 'settings',
			)
		)
	);
	exit;
}
add_action( 'admin_post_shawesome_sh_save_network', 'shawesome_sh_save_network' );

/**
 * Render the page in the network admin.
 */
function shawesome_sh_render_network_page() {
	if ( ! current_user_can( 'manage_network_options' ) ) {
		return;
	}

	$tabs = array(
		'sites'    => __( 'Sites', 'shawesome-security-headers' ),
		'minimum'  => __( 'Minimum headers', 'shawesome-security-headers' ),
		'csp'      => __( 'Content Security Policy', 'shawesome-security-headers' ),
		'reports'  => __( 'Reports', 'shawesome-security-headers' ),
		'settings' => __( 'Settings', 'shawesome-security-headers' ),
		'faq'      => __( 'FAQ', 'shawesome-security-headers' ),
	);
	// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only.
	$tab = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : '';
	if ( ! isset( $tabs[ $tab ] ) ) {
		$tab = 'sites';
	}
	?>
	<div class="wrap shawesome-sh">
		<?php shawesome_sh_render_title(); ?>

		<nav class="nav-tab-wrapper">
			<?php
			foreach ( $tabs as $slug => $label ) {
				printf(
					'<a href="%s" class="%s"%s>%s</a>',
					esc_url( shawesome_sh_network_page_url( 'sites' === $slug ? array() : array( 'tab' => $slug ) ) ),
					esc_attr( $slug === $tab ? 'nav-tab nav-tab-active' : 'nav-tab' ),
					$slug === $tab ? ' aria-current="page"' : '', // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- fixed string.
					esc_html( $label )
				);
			}
			?>
		</nav>

		<?php
		shawesome_sh_render_notice();

		if ( 'minimum' === $tab ) {
			shawesome_sh_render_minimum();
		} elseif ( 'csp' === $tab ) {
			shawesome_sh_render_csp_network();
		} elseif ( 'reports' === $tab ) {
			shawesome_sh_render_reports( 0 );
		} elseif ( 'settings' === $tab ) {
			shawesome_sh_render_install();
		} elseif ( 'faq' === $tab ) {
			shawesome_sh_render_faq();
		} else {
			shawesome_sh_render_sites();
		}
		?>
	</div>
	<?php
}

/**
 * Render the tab "Minimum headers". In a subdirectory network, headers for the
 * whole host are set here for all sites that share the host.
 */
function shawesome_sh_render_minimum() {
	$network = shawesome_sh_get_network_settings();
	$headers = shawesome_sh_headers();
	?>
	<p><?php esc_html_e( 'The selected value is the minimum for all sites in the network. Sites can choose stricter values, never weaker ones. Headers set externally on a site are not affected.', 'shawesome-security-headers' ); ?></p>
	<?php if ( ! is_subdomain_install() ) : ?>
		<p><?php esc_html_e( 'Strict-Transport-Security applies to a whole host. Sites under the domain of the network share it, so the value here is used for them; sites with an own domain may choose stricter values.', 'shawesome-security-headers' ); ?></p>
	<?php endif; ?>

	<?php shawesome_sh_render_subdomains_warning( $network['strict_transport'] ); ?>

	<form class="shawesome-sh-form" method="post" action="<?php echo esc_url( admin_url( 'admin-post.php?action=shawesome_sh_save_network' ) ); ?>">
		<?php wp_nonce_field( 'shawesome_sh_save_network' ); ?>

		<div class="shawesome-sh-card">
			<?php
			foreach ( array_keys( $headers ) as $key ) {
				shawesome_sh_render_row( $key, $network[ $key ], '', true );
			}
			?>
		</div>
		<?php shawesome_sh_render_opt_in_note( __( 'These headers can lock visitors out or break embedded content, so they start without a header. A minimum here turns them on for every site.', 'shawesome-security-headers' ) ); ?>

		<p class="submit">
			<?php submit_button( __( 'Save Changes', 'shawesome-security-headers' ), 'primary', 'submit', false ); ?>
			<button type="button" class="button hide-if-no-js shawesome-sh-reset"><?php esc_html_e( 'Reset to recommended', 'shawesome-security-headers' ); ?></button>
		</p>
	</form>
	<?php
}

/**
 * Render the tab "Sites": the table of sites, with headers set externally on
 * several of the listed sites grouped above it.
 */
function shawesome_sh_render_sites() {
	$table = new Shawesome_SH_Sites_Table();
	$table->prepare_items();

	$groups = array();
	foreach ( $table->items as $row ) {
		foreach ( wp_list_filter( $row['results'], array( 'status' => 'external' ) ) as $key => $result ) {
			$label              = shawesome_sh_headers()[ $key ]['header'] . ': ' . $result['value'];
			$groups[ $label ][] = $row['name'];
		}
	}

	foreach ( $groups as $label => $names ) {
		if ( count( $names ) > 1 ) {
			printf(
				'<div class="notice notice-info inline"><p>%s</p></div>',
				/* translators: 1: header and value, 2: number of sites */
				esc_html( sprintf( _n( '%1$s is set externally on %2$d of the listed sites. The plugin does not send this header there and cannot override it.', '%1$s is set externally on %2$d of the listed sites. The plugin does not send this header there and cannot override it.', count( $names ), 'shawesome-security-headers' ), $label, count( $names ) ) )
			);
		}
	}
	?>
	<form method="get">
		<input type="hidden" name="page" value="shawesome-security-headers">
		<input type="hidden" name="tab" value="sites">
		<?php
		$table->search_box( __( 'Search sites', 'shawesome-security-headers' ), 'shawesome-sh-sites' );
		$table->display();
		?>
	</form>
	<?php
}

/**
 * Data of a site for the table, read in the context of the site.
 *
 * @param WP_Site $site Site.
 * @return array<string, mixed>
 */
function shawesome_sh_site_row( $site ) {
	switch_to_blog( (int) $site->blog_id );

	$probe = shawesome_sh_get_probe();
	$row   = array(
		'id'      => (int) $site->blog_id,
		'name'    => get_option( 'blogname' ),
		'url'     => home_url( '/' ),
		'admin'   => admin_url( 'admin.php?page=shawesome-security-headers' ),
		'probe'   => $probe,
		'results' => shawesome_sh_site_evaluation(),
		'static'  => shawesome_sh_evaluate_static( $probe ),
		'network' => shawesome_sh_get_network_settings(),
	);

	restore_current_blog();

	return $row;
}

/**
 * Warnings of a site for the table.
 *
 * @param array<string, mixed> $row Result of shawesome_sh_site_row().
 * @return string[]
 */
function shawesome_sh_site_warnings( $row ) {
	$headers  = shawesome_sh_headers();
	$texts    = shawesome_sh_probe_texts();
	$warnings = array();
	$names    = array(
		'dropped'  => array(),
		'conflict' => array(),
		'below'    => array(),
		'static'   => array(),
	);

	foreach ( $texts['targets'] as $target => $label ) {
		if ( ! empty( $row['probe'][ $target ]['error'] ) ) {
			$warnings[] = $label . ': ' . sprintf( $texts['errors'][ $row['probe'][ $target ]['error'] ], $row['probe'][ $target ]['detail'] );
		}
	}

	foreach ( $row['results'] as $key => $result ) {
		$name = $headers[ $key ]['header'];

		if ( 'dropped' === $result['status'] ) {
			$names['dropped'][] = $name;
		}
		if ( $result['conflict'] ) {
			$names['conflict'][] = $name;
		}

		// Known values set externally below the minimum; unknown values cannot be ranked.
		$known = array_change_key_case( $headers[ $key ]['values'] );
		$value = strtolower( $result['value'] );
		if ( 'external' === $result['status'] && isset( $known[ $value ] ) && '' !== $row['network'][ $key ] && $known[ $value ] < $headers[ $key ]['values'][ $row['network'][ $key ] ] ) {
			$names['below'][] = $name;
		}
	}

	if ( ! empty( $row['probe']['static']['time'] ) ) {
		foreach ( wp_list_filter( $row['static'], array( 'status' => 'missing' ) ) as $key => $result ) {
			if ( 'page' === $headers[ $key ]['scope'] ) {
				$names['static'][] = $headers[ $key ]['header'];
			}
		}
	}

	$labels = array(
		/* translators: %s: header names */
		'dropped'  => __( 'Plugin headers do not arrive: %s', 'shawesome-security-headers' ),
		/* translators: %s: header names */
		'conflict' => __( 'Sent more than once with different values: %s', 'shawesome-security-headers' ),
		/* translators: %s: header names */
		'below'    => __( 'Set externally below the network minimum: %s', 'shawesome-security-headers' ),
		/* translators: %s: header names */
		'static'   => __( 'Missing on static files: %s', 'shawesome-security-headers' ),
	);

	foreach ( array_filter( $names ) as $type => $list ) {
		$warnings[] = sprintf( $labels[ $type ], implode( ', ', $list ) );
	}

	$deprecated = array();
	foreach ( array( 'pages', 'static' ) as $target ) {
		if ( isset( $row['probe'][ $target ]['headers'] ) ) {
			$deprecated += array_intersect_key( $row['probe'][ $target ]['headers'], array_flip( shawesome_sh_deprecated_headers() ) );
		}
	}
	if ( $deprecated ) {
		/* translators: %s: header names */
		$warnings[] = sprintf( __( 'Deprecated headers: %s', 'shawesome-security-headers' ), implode( ', ', array_keys( $deprecated ) ) );
	}

	return $warnings;
}
