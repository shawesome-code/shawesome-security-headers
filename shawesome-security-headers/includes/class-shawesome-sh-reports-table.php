<?php
/**
 * The table of reports on the Reports tab, of a site or, in the network
 * admin, of all sites.
 *
 * @package Shawesome_Security_Headers
 */

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

require_once ABSPATH . 'wp-admin/includes/class-wp-list-table.php';

/**
 * The table of reports with their status, sortable, with pages and actions.
 * The status "allowed" depends on the current policy of each site, so rows
 * are filtered, sorted and paginated after they are read.
 */
class Shawesome_SH_Reports_Table extends WP_List_Table {

	/**
	 * Site ID, 0 for all sites.
	 *
	 * @var int
	 */
	private $blog_id;

	/**
	 * Filter of the query, see shawesome_sh_get_reports().
	 *
	 * @var array{policy: string, directive: string, days: int, search: string}
	 */
	private $filter;

	/**
	 * Number of rows per status, before filtering by status.
	 *
	 * @var array<string, int>
	 */
	private $counts = array();

	/**
	 * Directives that occur in the reports, before filtering by status.
	 *
	 * @var string[]
	 */
	public $directives = array();

	/**
	 * Set up the table.
	 *
	 * @param int                                                                 $blog_id Site ID, 0 for all sites.
	 * @param array{policy: string, directive: string, days: int, search: string} $filter  Filter of the query.
	 */
	public function __construct(
		$blog_id = 0,
		$filter = array(
			'policy'    => '',
			'directive' => '',
			'days'      => 0,
			'search'    => '',
		)
	) {
		parent::__construct(
			array(
				'singular' => 'report',
				'plural'   => 'reports',
			)
		);

		$this->blog_id = $blog_id;
		$this->filter  = $filter;
	}

	/**
	 * Statuses with their labels and rating class, by status.
	 *
	 * @return array<string, array{label: string, class: string}>
	 */
	public static function statuses() {
		return array(
			'open'     => array(
				'label' => __( 'Open', 'shawesome-security-headers' ),
				'class' => 'is-missing',
			),
			'allowed'  => array(
				'label' => __( 'Allowed now', 'shawesome-security-headers' ),
				'class' => 'is-recommended',
			),
			'accepted' => array(
				'label' => __( 'Applied', 'shawesome-security-headers' ),
				'class' => 'is-recommended',
			),
			'ignored'  => array(
				'label' => __( 'Ignored', 'shawesome-security-headers' ),
				'class' => 'is-custom',
			),
		);
	}

	/**
	 * Status of the current view, from the request: a status or "all".
	 *
	 * @return string
	 */
	private function current_status() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only.
		$status = isset( $_REQUEST['report_status'] ) ? sanitize_key( wp_unslash( $_REQUEST['report_status'] ) ) : 'open';

		return 'all' === $status || isset( self::statuses()[ $status ] ) ? $status : 'open';
	}

	/**
	 * Columns of the table.
	 *
	 * @return array<string, string>
	 */
	public function get_columns() {
		$columns = array( 'cb' => '<input type="checkbox">' );

		if ( 0 === $this->blog_id ) {
			$columns['site'] = __( 'Site', 'shawesome-security-headers' );
		}
		if ( shawesome_sh_network_active() ) {
			$columns['policy'] = __( 'Policy', 'shawesome-security-headers' );
		}

		return $columns + array(
			'directive'  => __( 'Directive', 'shawesome-security-headers' ),
			'blocked'    => __( 'Blocked', 'shawesome-security-headers' ),
			'pages'      => __( 'Pages', 'shawesome-security-headers' ),
			'count'      => __( 'Count', 'shawesome-security-headers' ),
			'first_seen' => __( 'First seen', 'shawesome-security-headers' ),
			'last_seen'  => __( 'Last seen', 'shawesome-security-headers' ),
			'status'     => __( 'Status', 'shawesome-security-headers' ),
		);
	}

	/**
	 * Sortable columns; the first click sorts descending.
	 *
	 * @return array<string, array{0: string, 1: bool}>
	 */
	protected function get_sortable_columns() {
		return array(
			'count'      => array( 'count', true ),
			'first_seen' => array( 'first_seen', true ),
			'last_seen'  => array( 'last_seen', true ),
		);
	}

	/**
	 * Bulk actions.
	 *
	 * @return array<string, string>
	 */
	protected function get_bulk_actions() {
		return array(
			'ignore' => __( 'Ignore', 'shawesome-security-headers' ),
			'undo'   => __( 'Show again', 'shawesome-security-headers' ),
			'delete' => __( 'Delete', 'shawesome-security-headers' ),
		);
	}

	/**
	 * Links to the views by status, with their number of rows.
	 *
	 * @return array<string, string>
	 */
	protected function get_views() {
		$current = $this->current_status();
		$views   = array();
		$labels  = array( 'all' => __( 'All', 'shawesome-security-headers' ) ) + wp_list_pluck( self::statuses(), 'label' );

		foreach ( $labels as $status => $label ) {
			$count            = 'all' === $status ? array_sum( $this->counts ) : ( isset( $this->counts[ $status ] ) ? $this->counts[ $status ] : 0 );
			$views[ $status ] = sprintf(
				'<a href="%s"%s>%s <span class="count">(%s)</span></a>',
				esc_url( add_query_arg( 'report_status', $status, remove_query_arg( array( 'paged', 'updated' ) ) ) ),
				$status === $current ? ' class="current" aria-current="page"' : '',
				esc_html( $label ),
				esc_html( number_format_i18n( $count ) )
			);
		}

		return $views;
	}

	/**
	 * Read the reports, add their status, and filter, sort and paginate them.
	 */
	public function prepare_items() {
		$rows       = shawesome_sh_get_reports( $this->blog_id, $this->filter );
		$directives = array();
		$current    = $this->current_status();

		foreach ( $rows as $row ) {
			$blog_id = (int) $row->blog_id;

			if ( ! isset( $directives[ $blog_id ] ) ) {
				$switch = get_current_blog_id() !== $blog_id;
				if ( $switch ) {
					switch_to_blog( $blog_id );
				}
				$directives[ $blog_id ] = shawesome_sh_get_csp()['directives'];
				if ( $switch ) {
					restore_current_blog();
				}
			}

			$row->state = shawesome_sh_open_reports( array( $row ), $directives[ $blog_id ] ) ? 'open' : ( 'open' === $row->status ? 'allowed' : $row->status );
		}

		$this->counts     = array_count_values( wp_list_pluck( $rows, 'state' ) );
		$this->directives = array_unique( wp_list_pluck( $rows, 'directive' ) );

		if ( 'all' !== $current ) {
			$rows = wp_list_filter( $rows, array( 'state' => $current ) );
		}

		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- display only.
		$orderby = isset( $_REQUEST['orderby'] ) ? sanitize_key( wp_unslash( $_REQUEST['orderby'] ) ) : 'last_seen';
		$order   = isset( $_REQUEST['order'] ) && 'asc' === $_REQUEST['order'] ? 1 : -1;
		// phpcs:enable
		$orderby = in_array( $orderby, array( 'count', 'first_seen', 'last_seen' ), true ) ? $orderby : 'last_seen';

		usort(
			$rows,
			function ( $a, $b ) use ( $orderby, $order ) {
				$compare = 'count' === $orderby ? (int) $a->count <=> (int) $b->count : strcmp( $a->$orderby, $b->$orderby );
				return $order * $compare;
			}
		);

		$per_page              = 20;
		$this->items           = array_slice( $rows, ( $this->get_pagenum() - 1 ) * $per_page, $per_page );
		$this->_column_headers = array( $this->get_columns(), array(), $this->get_sortable_columns(), 'blocked' );
		$this->set_pagination_args(
			array(
				'total_items' => count( $rows ),
				'per_page'    => $per_page,
			)
		);
	}

	/**
	 * Text without rows.
	 */
	public function no_items() {
		echo esc_html( 'open' === $this->current_status() ? __( 'No open reports.', 'shawesome-security-headers' ) : __( 'No reports.', 'shawesome-security-headers' ) );
	}

	/**
	 * Checkbox of a row.
	 *
	 * @param object $item Row.
	 * @return string
	 */
	protected function column_cb( $item ) {
		return sprintf(
			'<label class="screen-reader-text" for="shawesome-sh-report-%1$d">%2$s</label><input type="checkbox" name="report[]" id="shawesome-sh-report-%1$d" value="%1$d">',
			(int) $item->id,
			/* translators: 1: directive, 2: blocked source */
			esc_html( sprintf( __( 'Select %1$s %2$s', 'shawesome-security-headers' ), $item->directive, $item->blocked ) )
		);
	}

	/**
	 * Name of the site.
	 *
	 * @param object $item Row.
	 * @return string
	 */
	protected function column_site( $item ) {
		return esc_html( get_blog_option( (int) $item->blog_id, 'blogname' ) );
	}

	/**
	 * Policy of the report.
	 *
	 * @param object $item Row.
	 * @return string
	 */
	protected function column_policy( $item ) {
		return esc_html( 'network' === $item->policy ? __( 'Network', 'shawesome-security-headers' ) : __( 'Site', 'shawesome-security-headers' ) );
	}

	/**
	 * Directive.
	 *
	 * @param object $item Row.
	 * @return string
	 */
	protected function column_directive( $item ) {
		return '<code>' . esc_html( $item->directive ) . '</code>';
	}

	/**
	 * Blocked source, with the actions of the row: the bulk actions for this
	 * report.
	 *
	 * @param object $item Row.
	 * @return string
	 */
	protected function column_blocked( $item ) {
		$actions = array();

		foreach ( $this->get_bulk_actions() as $action => $label ) {
			if ( ( 'ignore' === $action && 'ignored' === $item->status ) || ( 'undo' === $action && 'ignored' !== $item->status ) ) {
				continue;
			}

			$url                = wp_nonce_url(
				add_query_arg(
					array(
						'action'   => $action,
						'report[]' => (int) $item->id,
					)
				),
				'bulk-reports'
			);
			$actions[ $action ] = sprintf( '<a href="%s"%s>%s</a>', esc_url( $url ), 'delete' === $action ? ' class="submitdelete"' : '', esc_html( $label ) );
		}

		return '<code class="shawesome-sh-strong">' . esc_html( shawesome_sh_blocked_label( $item ) ) . '</code>' . $this->row_actions( $actions );
	}

	/**
	 * Pages of the report: the first, the others to expand.
	 *
	 * @param object $item Row.
	 * @return string
	 */
	protected function column_pages( $item ) {
		$pages = shawesome_sh_report_pages( $item );

		if ( ! $pages ) {
			return '&mdash;';
		}
		if ( 1 === count( $pages ) ) {
			return '<code>' . esc_html( $pages[0] ) . '</code>';
		}

		return sprintf(
			'<details class="shawesome-sh-pages"><summary><code>%s</code> %s</summary><ul><li><code>%s</code></li></ul></details>',
			esc_html( $pages[0] ),
			/* translators: %d: number of further pages */
			esc_html( sprintf( _n( '+ %d more page', '+ %d more pages', count( $pages ) - 1, 'shawesome-security-headers' ), count( $pages ) - 1 ) ),
			implode( '</code></li><li><code>', array_map( 'esc_html', array_slice( $pages, 1 ) ) )
		);
	}

	/**
	 * Number of reports.
	 *
	 * @param object $item Row.
	 * @return string
	 */
	protected function column_count( $item ) {
		return '<strong>' . esc_html( number_format_i18n( (int) $item->count ) ) . '</strong>';
	}

	/**
	 * First occurrence.
	 *
	 * @param object $item Row.
	 * @return string
	 */
	protected function column_first_seen( $item ) {
		return esc_html( wp_date( get_option( 'date_format' ), (int) strtotime( $item->first_seen . ' UTC' ) ) );
	}

	/**
	 * Last occurrence.
	 *
	 * @param object $item Row.
	 * @return string
	 */
	protected function column_last_seen( $item ) {
		return esc_html( wp_date( get_option( 'date_format' ) . ', ' . get_option( 'time_format' ), (int) strtotime( $item->last_seen . ' UTC' ) ) );
	}

	/**
	 * Status as a chip.
	 *
	 * @param object $item Row.
	 * @return string
	 */
	protected function column_status( $item ) {
		$status = self::statuses()[ $item->state ];

		return sprintf( '<span class="shawesome-sh-rating %s">%s</span>', esc_attr( $status['class'] ), esc_html( $status['label'] ) );
	}
}
