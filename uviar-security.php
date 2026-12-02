<?php
/**
 * Plugin Name: UVIAR Security Monitor
 * Description: Read-only security monitoring for WordPress administrators, failed logins, and selected core files.
 * Version: 1.1.0
 * Requires at least: 5.8
 * Requires PHP: 7.4
 * License: GPL-2.0-or-later
 * Domain Path: /languages
 * Text Domain: uviar-security-monitor
 */
if (!defined('ABSPATH')) { exit; }
define('UVIAR_SECURITY_VERSION', '1.1.0');
define('UVIAR_SECURITY_PATH', plugin_dir_path(__FILE__));
require_once UVIAR_SECURITY_PATH . 'includes/class-uviar-security.php';
register_activation_hook(__FILE__, array('UVIAR_Security', 'activate'));
register_deactivation_hook(__FILE__, array('UVIAR_Security', 'deactivate'));
// Preserve bundled Dutch translations when no WordPress.org language pack is available.
add_filter('load_textdomain_mofile', static function ($mofile, $domain) {
    if ('uviar-security-monitor' === $domain && !is_readable($mofile)) {
        $bundled = UVIAR_SECURITY_PATH . 'languages/' . basename($mofile);
        if (is_readable($bundled)) { return $bundled; }
    }
    return $mofile;
}, 10, 2);
UVIAR_Security::init();
