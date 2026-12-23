<?php
/**
 * Write the server configuration of the Overview tab into the .htaccess of
 * the installation (Apache), between markers of the plugin.
 *
 * Targets:
 *
 * - pages: the plugin's headers that do not arrive (page cache, server).
 *   In a network, all sites share the .htaccess: the block has a section
 *   per host, and only sites with a host of their own (subdomains, own
 *   domains) get one (see shawesome_sh_htaccess_host()). A user who manages
 *   the network adds or removes it on the site; saving on the site keeps an
 *   existing section in line with its settings.
 * - static: the headers missing on static files. In a network only on the
 *   main site, by a user who manages the network, as it applies to all sites.
 *
 * Deactivating the plugin removes both blocks.
 *
 * @package Shawesome_Security_Headers
 */

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Marker of a target in the .htaccess. WordPress finds markers by their
 * start, so no marker may be the start of another.
 *
 * @param string $target "pages" or "static".
 * @return string
 */
function shawesome_sh_htaccess_marker( $target ) {
	return 'static' === $target ? 'shawesome Security Headers: static files' : 'shawesome Security Headers: pages';
}

/**
 * Path of the .htaccess of the installation.
 *
 * @return string
 */
function shawesome_sh_htaccess_file() {
	require_once ABSPATH . 'wp-admin/includes/file.php';

	return get_home_path() . '.htaccess';
}

/**
 * Targets the current user may write on this site: none unless the server is
 * Apache (or compatible) and the .htaccess can be written. To add or remove a
 * section of the pages block in a network, the user has to manage the
 * network; to keep an existing one in line with the settings ($sync), managing
 * the site is enough, as the section is built from the checked settings.
 *
 * @param bool $sync Whether for keeping existing blocks in line.
 * @return string[]
 */
function shawesome_sh_htaccess_targets( $sync = false ) {
	global $is_apache;

	$file = shawesome_sh_htaccess_file();
	if ( ! $is_apache || ! wp_is_writable( file_exists( $file ) ? $file : dirname( $file ) ) ) {
		return array();
	}

	if ( ! is_multisite() ) {
		return current_user_can( 'manage_options' ) ? array( 'pages', 'static' ) : array();
	}

	$targets = array();
	if ( '' !== shawesome_sh_htaccess_host() && current_user_can( $sync ? 'manage_options' : 'manage_network_options' ) ) {
		$targets[] = 'pages';
	}
	if ( is_main_site() && current_user_can( 'manage_network_options' ) ) {
		$targets[] = 'static';
	}

	return $targets;
}

/**
 * Host of the current site for its section of the pages block in a network,
 * '' when it has none: on a single site, for sites that share the host of the
 * network (their pages could not be told apart), and for hosts that are not
 * a plain host name with an optional port.
 *
 * @return string Lowercase host, with the port if the address has one.
 */
function shawesome_sh_htaccess_host() {
	if ( ! is_multisite() || shawesome_sh_shares_network_host() ) {
		return '';
	}

	$url  = wp_parse_url( home_url() );
	$host = strtolower( ( isset( $url['host'] ) ? $url['host'] : '' ) . ( isset( $url['port'] ) ? ':' . $url['port'] : '' ) );

	return preg_match( '/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$/', $host ) ? $host : '';
}

/**
 * Sections of the pages block in a network, by host.
 *
 * @return array<string, string[]> Host => directives, without indentation.
 */
function shawesome_sh_htaccess_sections() {
	require_once ABSPATH . 'wp-admin/includes/misc.php';

	$sections = array();
	$host     = '';

	foreach ( extract_from_markers( shawesome_sh_htaccess_file(), shawesome_sh_htaccess_marker( 'pages' ) ) as $line ) {
		$line = trim( $line );

		if ( preg_match( '/^<If "tolower\(%\{HTTP_HOST\}\) == \'([^\']+)\'">$/', $line, $match ) ) {
			$host              = $match[1];
			$sections[ $host ] = array();
		} elseif ( '</If>' === $line ) {
			$host = '';
		} elseif ( '' !== $host && '' !== $line && '#' !== $line[0] ) {
			$sections[ $host ][] = $line;
		}
	}

	return $sections;
}

/**
 * Replace the section of a host in the pages block of a network, or remove
 * it with an empty list. The block is read and written under a lock, so sites
 * saving at the same time do not drop each other's sections. Without
 * sections, the block is removed.
 *
 * @param string   $host  Host, see shawesome_sh_htaccess_host().
 * @param string[] $lines Directives of the section.
 * @return bool Whether the file is as requested.
 */
function shawesome_sh_htaccess_set_section( $host, $lines ) {
	global $wpdb;

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- a lock across requests, nothing to cache.
	if ( '1' !== $wpdb->get_var( "SELECT GET_LOCK('shawesome_sh_htaccess', 10)" ) ) {
		return false;
	}

	$sections = shawesome_sh_htaccess_sections();
	if ( $lines ) {
		$sections[ $host ] = array_map( 'trim', $lines );
	} else {
		unset( $sections[ $host ] );
	}

	$block = array();
	if ( $sections ) {
		$block[] = '# shawesome Security Headers - per site of the network, when a page cache or the server drops them, not for wp-admin, wp-login.php and the REST API';
		$block[] = '<IfModule mod_headers.c>';
		foreach ( $sections as $name => $section ) {
			$block[] = "\t<If \"tolower(%{HTTP_HOST}) == '" . $name . "'\">";
			foreach ( $section as $line ) {
				$block[] = "\t\t" . $line;
			}
			$block[] = "\t</If>";
		}
		$block[] = '</IfModule>';
	}

	$written = shawesome_sh_htaccess_put( 'pages', $block );

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- releases the lock above.
	$wpdb->query( "SELECT RELEASE_LOCK('shawesome_sh_htaccess')" );

	return $written;
}

/**
 * Remove the section of a site that is deleted, whose address changed, or
 * that deactivates the plugin.
 *
 * @param WP_Site      $site     The site, or its new state.
 * @param WP_Site|null $previous The previous state, on an update.
 */
function shawesome_sh_htaccess_drop_site( $site, $previous = null ) {
	$old = $previous ? $previous : $site;

	if ( $previous && $previous->domain === $site->domain ) {
		return;
	}

	if ( isset( shawesome_sh_htaccess_sections()[ strtolower( $old->domain ) ] ) ) {
		shawesome_sh_htaccess_set_section( strtolower( $old->domain ), array() );
	}
}
add_action( 'wp_delete_site', 'shawesome_sh_htaccess_drop_site' );
add_action( 'wp_update_site', 'shawesome_sh_htaccess_drop_site', 10, 2 );

/**
 * Directives of the plugin in the .htaccess for a target, without comments.
 * For the pages block of a network, those of the section of the current
 * site, indented like on a single site.
 *
 * @param string $target "pages" or "static".
 * @return string[]
 */
function shawesome_sh_htaccess_lines( $target ) {
	require_once ABSPATH . 'wp-admin/includes/misc.php';

	if ( 'pages' === $target && is_multisite() ) {
		$sections = shawesome_sh_htaccess_sections();
		$host     = shawesome_sh_htaccess_host();

		return isset( $sections[ $host ] ) ? preg_filter( '/^/', "\t", $sections[ $host ] ) : array();
	}

	$lines = extract_from_markers( shawesome_sh_htaccess_file(), shawesome_sh_htaccess_marker( $target ) );

	return array_values(
		array_filter(
			$lines,
			function ( $line ) {
				$line = trim( $line );
				return '' !== $line && '#' !== $line[0];
			}
		)
	);
}

/**
 * Replace the block of a target; in a network the pages block only gets the
 * section of the current site (see shawesome_sh_htaccess_set_section()).
 *
 * @param string   $target "pages" or "static".
 * @param string[] $lines  Lines of the block.
 * @return bool Whether the file is as requested.
 */
function shawesome_sh_htaccess_write( $target, $lines ) {
	if ( 'pages' === $target && is_multisite() ) {
		$host = shawesome_sh_htaccess_host();

		return '' !== $host && shawesome_sh_htaccess_set_section( $host, $lines );
	}

	return shawesome_sh_htaccess_put( $target, $lines );
}

/**
 * Replace the whole block of a target. An empty list removes the block with
 * its markers (or, where WordPress may not write files directly, empties
 * it); a target without a block is left alone, so removing twice changes
 * nothing.
 *
 * @param string   $target "pages" or "static".
 * @param string[] $lines  Lines of the block.
 * @return bool Whether the file is as requested.
 */
function shawesome_sh_htaccess_put( $target, $lines ) {
	global $wp_filesystem;

	require_once ABSPATH . 'wp-admin/includes/misc.php';
	require_once ABSPATH . 'wp-admin/includes/file.php';

	$file   = shawesome_sh_htaccess_file();
	$marker = shawesome_sh_htaccess_marker( $target );

	if ( $lines ) {
		return insert_with_markers( $file, $marker, $lines );
	}

	if ( ! extract_from_markers( $file, $marker ) ) {
		return true;
	}

	if ( 'direct' === get_filesystem_method( array(), dirname( $file ) ) && WP_Filesystem() ) {
		$contents = (string) $wp_filesystem->get_contents( $file );
		// insert_with_markers() joins the block with one line break before it.
		$pattern = '/\R?^# BEGIN ' . preg_quote( $marker, '/' ) . '$.*?^# END ' . preg_quote( $marker, '/' ) . '$/ms';

		return $wp_filesystem->put_contents( $file, (string) preg_replace( $pattern, '', $contents, 1 ), FS_CHMOD_FILE );
	}

	return insert_with_markers( $file, $marker, array() );
}

/**
 * Headers the block of a target sends: those in the block and those the
 * check finds missing, with the value the site sets now. Headers the site no
 * longer sends, or no longer sends on static files, are left out, so the
 * block follows the settings. The policies count as one: a block with one of
 * their headers gets the headers of the policies as they are now (another
 * mode changes the header name; a policy turned off leaves the block).
 *
 * @param string $target "pages" or "static".
 * @return array<string, string> Header name => value.
 */
function shawesome_sh_htaccess_headers( $target ) {
	$names     = shawesome_sh_server_headers()[ $target ];
	$effective = shawesome_sh_site_effective();
	$off       = shawesome_sh_get_settings()['static_off'];
	$headers   = array();

	foreach ( shawesome_sh_htaccess_lines( $target ) as $line ) {
		if ( preg_match( '/^\s*Header always set (\S+)/', $line, $match ) ) {
			$names[ $match[1] ] = '';
		}
	}

	foreach ( shawesome_sh_headers() as $key => $header ) {
		$fits = 'pages' === $target || ( in_array( $key, shawesome_sh_static_keys(), true ) && ! in_array( $key, $off, true ) );

		if ( $fits && isset( $names[ $header['header'] ] ) && '' !== $effective[ $key ]['value'] ) {
			$headers[ $header['header'] ] = $effective[ $key ]['value'];
		}
	}

	if ( 'pages' === $target && array_intersect_key( $names, array_flip( shawesome_sh_csp_header_names() ) ) ) {
		$headers += shawesome_sh_csp_server_headers( false );
	}

	return $headers;
}

/**
 * Lines of the block of a target, empty when it sends no header. For the
 * pages block of a network, only the directives of the section of the site.
 *
 * @param string $target "pages" or "static".
 * @return string[]
 */
function shawesome_sh_htaccess_block( $target ) {
	$headers = shawesome_sh_htaccess_headers( $target );
	$lines   = $headers ? explode( "\n", shawesome_sh_snippets( $headers, 'static' === $target )['apache'] ) : array();

	return 'pages' === $target && is_multisite() ? array_values( preg_grep( '/^\s*Header /', $lines ) ) : $lines;
}

/**
 * Rewrite the blocks that exist, after the settings changed. Only for the
 * targets the current user may write.
 *
 * @return bool Whether a block changed.
 */
function shawesome_sh_htaccess_sync() {
	$changed = false;

	foreach ( shawesome_sh_htaccess_targets( true ) as $target ) {
		$current = shawesome_sh_htaccess_lines( $target );
		$block   = shawesome_sh_htaccess_block( $target );
		$compare = array_values(
			array_filter(
				$block,
				function ( $line ) {
					return '' !== trim( $line ) && '#' !== trim( $line )[0];
				}
			)
		);

		if ( $current && $compare !== $current ) {
			shawesome_sh_htaccess_write( $target, $block );
			$changed = true;
		}
	}

	return $changed;
}

/**
 * Bring the blocks in line with the settings and check again, after saving
 * settings, so the result shows whether the new values arrive. A header or
 * policy turned on again is only missing after the check, so sync once more.
 */
function shawesome_sh_sync_and_check() {
	shawesome_sh_htaccess_sync();
	shawesome_sh_run_probe();
	if ( shawesome_sh_htaccess_sync() ) {
		shawesome_sh_run_probe();
	}
}

/**
 * Remove both blocks, with the sections of all sites, on deactivation.
 */
function shawesome_sh_htaccess_remove_all() {
	foreach ( array( 'pages', 'static' ) as $target ) {
		shawesome_sh_htaccess_put( $target, array() );
	}
}

/**
 * Write or remove the block of a target (posted to admin-post.php?action=shawesome_sh_htaccess).
 * The block is built from the current check, never from posted text. If the
 * site answers with a server error afterwards, the block is removed again.
 */
function shawesome_sh_htaccess_action() {
	$target = isset( $_POST['target'] ) ? sanitize_key( wp_unslash( $_POST['target'] ) ) : '';
	$remove = isset( $_POST['do'] ) && 'remove' === $_POST['do'];

	if ( ! in_array( $target, shawesome_sh_htaccess_targets(), true ) ) {
		wp_die( esc_html__( 'Sorry, you are not allowed to change the .htaccess.', 'shawesome-security-headers' ), '', array( 'response' => 403 ) );
	}
	check_admin_referer( 'shawesome_sh_htaccess_' . $target );

	$lines  = $remove ? array() : shawesome_sh_htaccess_block( $target );
	$notice = shawesome_sh_htaccess_write( $target, $lines ) ? 'htaccess' : 'htaccess-failed';

	// In a network the pages block names the hosts of the sites with a
	// section; if a server in front serves the .htaccess, remove it.
	if ( $lines && 'pages' === $target && is_multisite() && shawesome_sh_htaccess_exposed() ) {
		shawesome_sh_htaccess_put( 'pages', array() );
		$notice = 'htaccess-exposed';
	}

	$probe = shawesome_sh_run_probe();
	foreach ( array( 'pages', 'live', 'static' ) as $checked ) {
		if ( $lines && 'http' === $probe[ $checked ]['error'] && '5' === substr( $probe[ $checked ]['detail'], 0, 1 ) ) {
			shawesome_sh_htaccess_write( $target, array() );
			shawesome_sh_run_probe();
			$notice = 'htaccess-reverted';
			break;
		}
	}

	wp_safe_redirect( shawesome_sh_page_url( array( 'updated' => $notice ) ) );
	exit;
}
add_action( 'admin_post_shawesome_sh_htaccess', 'shawesome_sh_htaccess_action' );

/**
 * Whether visitors can download the .htaccess, for example from a server in
 * front of Apache that serves files directly. Apache itself denies .ht files.
 *
 * @return bool
 */
function shawesome_sh_htaccess_exposed() {
	$response = wp_safe_remote_get( home_url( '/.htaccess' ), array( 'timeout' => 5 ) );

	return 200 === wp_remote_retrieve_response_code( $response ) && false !== strpos( wp_remote_retrieve_body( $response ), shawesome_sh_htaccess_marker( 'pages' ) );
}

/**
 * Render the button that writes a target to the .htaccess, or removes it.
 *
 * @param string $target "pages" or "static".
 * @param bool   $remove Whether the button removes the block.
 */
function shawesome_sh_render_htaccess_button( $target, $remove = false ) {
	if ( ! in_array( $target, shawesome_sh_htaccess_targets(), true ) ) {
		return;
	}
	?>
	<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php?action=shawesome_sh_htaccess' ) ); ?>" class="shawesome-sh-htaccess">
		<?php wp_nonce_field( 'shawesome_sh_htaccess_' . $target ); ?>
		<input type="hidden" name="target" value="<?php echo esc_attr( $target ); ?>">
		<?php if ( $remove ) : ?>
			<button type="submit" name="do" value="remove" class="button"><?php esc_html_e( 'Remove from .htaccess', 'shawesome-security-headers' ); ?></button>
		<?php else : ?>
			<button type="submit" name="do" value="write" class="button button-primary"><?php esc_html_e( 'Add to .htaccess', 'shawesome-security-headers' ); ?></button>
			<span class="shawesome-sh-muted">
				<?php
				echo esc_html(
					is_multisite() && 'static' === $target
						? __( 'Applies to all sites of the network. Removed again when the plugin is deactivated.', 'shawesome-security-headers' )
						: __( 'Removed again when the plugin is deactivated.', 'shawesome-security-headers' )
				);
				?>
			</span>
		<?php endif; ?>
	</form>
	<?php
}
