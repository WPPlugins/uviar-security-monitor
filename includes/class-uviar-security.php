<?php
if (!defined('ABSPATH')) { exit; }
final class UVIAR_Security {
    const EVENTS = 'uviar_security_events';
    const BASELINE = 'uviar_security_core_baseline';
    const CRON = 'uviar_security_daily_scan';
    const MAX_EVENTS = 150;
    const RETENTION_DAYS = 30;
    const REPEATED_LOGIN_EMAIL = 'uviar_security_repeated_login_email';
    const EMAIL_ALERTS = 'uviar_security_email_alerts';
    const ALERT_EMAIL = 'uviar_security_alert_email';
    const PENDING_EMAIL = 'uviar_security_pending_email';
    const LOGIN_SOURCES = 'uviar_security_login_sources';
    const LOGIN_ATTEMPTS = 'uviar_security_login_attempts';
    const ALERT_COOLDOWNS = 'uviar_security_alert_cooldowns';
    const LOGIN_THRESHOLD = 'uviar_security_login_threshold';
    const LOGIN_COOLDOWN = 'uviar_security_login_cooldown';
    const LOGIN_WINDOW = 'uviar_security_login_window';
    const LAST_ALERT = 'uviar_security_last_alert';
    const WELCOME_SEEN = 'uviar_security_welcome_seen';
    const FILE_ALERT_STATE = 'uviar_security_file_alert_state';
    const ABSENCE_META = '_uviar_security_absence_snapshot';
    const ABSENCE_CRON = 'uviar_security_absence_check';
    const ABSENCE_STATUS = '_uviar_security_absence_status';
    const LAST_SCAN = 'uviar_security_last_scan_result';
    const LAST_PERFORMANCE = 'uviar_security_last_scan_performance';
    const TEST_OPTION = 'uviar_security_fixture_enabled';
    const TEST_FILE = 'uviar-security-test.txt';

    public static function init() {
        add_action('admin_post_uviar_security_messages', array(__CLASS__, 'messages_action'));
        add_action('admin_menu', array(__CLASS__, 'menu'));
        add_action('admin_enqueue_scripts', array(__CLASS__, 'enqueue_assets'));
        add_action('admin_init', array(__CLASS__, 'check_pending_absence')); 
        add_action('upgrader_process_complete', array(__CLASS__, 'record_update'), 10, 2);
        add_action('admin_post_uviar_security_welcome_done', array(__CLASS__, 'welcome_done'));
        add_action('user_register', array(__CLASS__, 'new_user'), 10, 1);
        add_action('set_user_role', array(__CLASS__, 'role_change'), 10, 3);
        add_action('wp_login_failed', array(__CLASS__, 'failed_login'), 10, 1);
        add_action('wp_logout', array(__CLASS__, 'absence_logout'), 10, 1);
        add_action('wp_login', array(__CLASS__, 'absence_login'), 10, 2);
        add_action('wp_login', array(__CLASS__, 'login_after_failures'), 10, 2);
        add_action(self::ABSENCE_CRON, array(__CLASS__, 'absence_compare'), 10, 2);
        add_action(self::CRON, array(__CLASS__, 'scan'));
        add_action(self::CRON, array(__CLASS__, 'prune_scheduled'));
        add_action('admin_post_uviar_security_clear_log', array(__CLASS__, 'clear_log'));
        add_action('admin_post_uviar_security_scan', array(__CLASS__, 'manual_scan'));
        add_action('admin_post_uviar_security_reset', array(__CLASS__, 'reset_baseline'));
        add_action('admin_post_uviar_security_settings', array(__CLASS__, 'save_settings'));
        add_action('admin_post_uviar_security_test_mail', array(__CLASS__, 'test_mail'));
        add_action('admin_post_uviar_security_verify_email', array(__CLASS__, 'verify_email'));
    }
    /** Log updates reported by WordPress, without declaring changed files safe. */
    public static function record_update($upgrader, $hook_extra) {
        if (!is_array($hook_extra) || ($hook_extra['action'] ?? '') !== 'update') { return; }
        $type = $hook_extra['type'] ?? '';
        if (!in_array($type, array('core', 'plugin', 'theme'), true)) { return; }
        $items = array();
        if ($type === 'plugin') {
            $items = !empty($hook_extra['plugins']) && is_array($hook_extra['plugins']) ? $hook_extra['plugins'] : array();
            if (isset($hook_extra['plugin'])) { $items[] = $hook_extra['plugin']; }
        } elseif ($type === 'theme') {
            $items = !empty($hook_extra['themes']) && is_array($hook_extra['themes']) ? $hook_extra['themes'] : array();
            if (isset($hook_extra['theme'])) { $items[] = $hook_extra['theme']; }
        } else {
            $items = array('WordPress-kern');
        }
        $items = array_values(array_unique(array_filter(array_map('sanitize_text_field', $items), 'strlen')));
        $actor = get_current_user_id() ? wp_get_current_user()->user_login : 'automatisch of onbekend';
        $label = implode(', ', array_slice($items, 0, 15));
        if (count($items) > 15) { $label .= ' (en ' . (count($items) - 15) . ' meer)'; }
        self::record('update', 'WordPress-update gemeld: ' . $type . ($label !== '' ? ' — ' . $label : '') . '; uitvoerder: ' . $actor . '. Dit is geen veiligheidsverklaring.');
    }
    public static function activate() {
        if (!wp_next_scheduled(self::CRON)) { wp_schedule_event(time() + HOUR_IN_SECONDS, 'daily', self::CRON); }
        if (false === get_option(self::BASELINE, false)) {
            self::set_baseline();
            self::record_event('scan', 'initial_baseline_created');
        }
        // Older test builds may have left fixture monitoring enabled. Never expose it in a release build.
        if (get_option(self::TEST_OPTION, 'no') === 'yes') { update_option(self::TEST_OPTION, 'no', false); }
        $baseline = get_option(self::BASELINE, array());
        if (is_array($baseline) && array_key_exists(self::TEST_FILE, $baseline)) {
            unset($baseline[self::TEST_FILE]);
            update_option(self::BASELINE, $baseline, false);
        }
    }
    public static function deactivate() {
        wp_clear_scheduled_hook(self::CRON);
        wp_clear_scheduled_hook(self::ABSENCE_CRON);
        // Keep stored snapshots and log data for a possible reactivation.
    }
    private static function record($type, $message) {
        $events = self::recent_events();
        array_unshift($events, array('time' => current_time('mysql'), 'utc' => time(), 'type' => sanitize_key($type), 'message' => sanitize_text_field($message)));
        update_option(self::EVENTS, array_slice($events, 0, self::MAX_EVENTS), false);
    }
    private static function record_event($type, $code, $args = array()) {
        $events = self::recent_events();
        $clean_args = array();
        foreach ((array) $args as $key => $value) {
            $clean_args[sanitize_key((string) $key)] = sanitize_text_field((string) $value);
        }
        array_unshift($events, array(
            'time' => current_time('mysql'),
            'utc' => time(),
            'type' => sanitize_key($type),
            'code' => sanitize_key($code),
            'args' => $clean_args,
        ));
        update_option(self::EVENTS, array_slice($events, 0, self::MAX_EVENTS), false);
    }

    private static function recent_events() {
        $events = get_option(self::EVENTS, array());
        if (!is_array($events)) { return array(); }
        $cutoff = time() - self::RETENTION_DAYS * DAY_IN_SECONDS;
        return array_values(array_filter($events, static function($event) use ($cutoff) {
            if (!is_array($event) || empty($event['time']) || !is_string($event['time'])) { return false; }
            try { $time = isset($event['utc']) ? absint($event['utc']) : (new DateTimeImmutable($event['time'], wp_timezone()))->getTimestamp(); } catch (Exception $e) { return false; }
            return false !== $time && $time >= $cutoff;
        }));
    }
    private static function event_time($event) {
        // New events use absolute timestamps; old events retain their original local display.
        return isset($event['utc']) ? wp_date('Y-m-d H:i:s', absint($event['utc'])) : (string) ($event['time'] ?? '');
    }
    private static function recipient() {
        $verified = get_option(self::ALERT_EMAIL, '');
        return is_email($verified) ? $verified : get_option('admin_email');
    }
    public static function verify_email() {
        if (!current_user_can('manage_options')) { wp_die('Onvoldoende rechten', '', array('response' => 403)); }
        $nonce = isset($_GET['_wpnonce']) ? sanitize_text_field(wp_unslash($_GET['_wpnonce'])) : '';
        if (!wp_verify_nonce($nonce, 'uviar_security_verify_email')) { wp_die('Ongeldige of verlopen bevestigingslink.', '', array('response' => 403)); }
        $token = isset($_GET['token']) ? sanitize_text_field(wp_unslash($_GET['token'])) : '';
        $pending = get_option(self::PENDING_EMAIL, array());
        if (is_array($pending) && !empty($pending['email']) && !empty($pending['hash']) && !empty($pending['expires']) && time() <= $pending['expires'] && hash_equals($pending['hash'], hash('sha256', $token))) {
            update_option(self::ALERT_EMAIL, sanitize_email($pending['email']), false);
            delete_option(self::PENDING_EMAIL);
            self::record_event('admin', 'alert_email_verified');
            $notice = 'email_verified';
        } else { $notice = 'email_invalid'; }
        wp_safe_redirect(add_query_arg('uviar_notice', $notice, admin_url('admin.php?page=uviar-security')));
        exit;
    }
    private static function prune_events() {
        $old = get_option(self::EVENTS, array());
        $recent = array_slice(self::recent_events(), 0, self::MAX_EVENTS);
        if ($recent !== $old) { update_option(self::EVENTS, $recent, false); }
        return $recent;
    }
    public static function prune_scheduled() { self::prune_events(); update_option(self::LOGIN_SOURCES, self::login_sources(), false); }
    public static function clear_log() {
        if (!current_user_can('manage_options')) { wp_die('Onvoldoende rechten', '', array('response' => 403)); }
        check_admin_referer('uviar_security_clear_log');
        update_option(self::EVENTS, array(), false);
        delete_option(self::LOGIN_SOURCES);
        delete_option(self::LOGIN_ATTEMPTS);
        wp_safe_redirect(add_query_arg('uviar_notice', 'cleared', admin_url('admin.php?page=uviar-security')));
        exit;
    }
    public static function new_user($user_id) {
        $user = get_userdata($user_id);
        if ($user && in_array('administrator', (array) $user->roles, true)) {
            self::record_event('admin', 'admin_created', array('user_id' => absint($user_id)));
            self::alert_admin('Nieuw beheerdersaccount aangemaakt', $user_id);
        }
    }
    public static function role_change($user_id, $role, $old_roles) {
        if ('administrator' === $role && !in_array('administrator', (array) $old_roles, true)) {
            self::record_event('admin', 'admin_granted', array('user_id' => absint($user_id)));
            self::alert_admin('Beheerdersrechten toegekend', $user_id);
        }
    }
    private static function login_source() {
        $ip = isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '';
        return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '';
    }
    private static function login_sources() {
        $sources = get_option(self::LOGIN_SOURCES, array());
        if (!is_array($sources)) { return array(); }
        $cutoff = time() - self::setting_int(self::LOGIN_WINDOW, 10, 1, 60) * MINUTE_IN_SECONDS;
        return array_filter($sources, static function($row) use ($cutoff) { return is_array($row) && ($row['last'] ?? 0) > $cutoff; });
    }
    public static function failed_login($username) {
        $now = time();
        $window = self::setting_int(self::LOGIN_WINDOW, 10, 1, 60);
        $threshold = self::setting_int(self::LOGIN_THRESHOLD, 5, 2, 30);
        $ip = self::login_source();
        $name = substr(sanitize_text_field((string) $username), 0, 100);
        // Store a keyed fingerprint, not a raw IP or attempted username.
        $key = hash_hmac('sha256', $ip !== '' ? $ip : 'unknown', wp_salt('auth'));
        $sources = self::login_sources();
        $row = $sources[$key] ?? array('times'=>array(), 'names'=>array(), 'last'=>0);
        $row['times'] = array_values(array_filter($row['times'], static function($t) use ($now,$window) { return $t > $now - $window * MINUTE_IN_SECONDS; }));
        $row['times'][] = $now;
        $row['times'] = array_slice($row['times'], -500);
        $row['names'] = array_filter($row['names'], static function($t) use ($now,$window) { return $t > $now - $window * MINUTE_IN_SECONDS; });
        $row['names'][hash_hmac('sha256', strtolower($name), wp_salt('auth'))] = $now;
        $row['names'] = array_slice($row['names'], -30, null, true);
        $row['last'] = $now;
        unset($sources[$key]); $sources[$key] = $row;
        update_option(self::LOGIN_SOURCES, array_slice($sources, -200, null, true), false);
        $count = count($row['times']);
        $rapid = count(array_filter($row['times'], static function($t) use ($now) { return $t >= $now - 10; }));
        $names = count($row['names']);
        $risk = $ip !== '' && ($rapid >= 5 || $names >= 3 || $count >= 20) ? 'high' : ($count >= $threshold ? 'warning' : 'info');
        $args = array('source'=>substr($key,0,12),'count'=>$count,'window'=>$window,'rapid'=>$rapid,'names'=>$names,'risk'=>$risk);
        // Update one recent entry per source rather than filling the log with duplicates.
        $events = self::recent_events();
        foreach ($events as $i=>$event) {
            if (($event['code'] ?? '') === 'login_behavior' && ($event['args']['source'] ?? '') === $args['source'] && ($event['utc'] ?? 0) > $now - $window * MINUTE_IN_SECONDS) { unset($events[$i]); break; }
        }
        array_unshift($events,array('time'=>current_time('mysql'),'utc'=>$now,'type'=>'login','code'=>'login_behavior','args'=>$args));
        update_option(self::EVENTS,array_slice(array_values($events),0,self::MAX_EVENTS),false);
        // Preserve the existing site-wide alert threshold for distributed attempts.
        $attempts = get_option(self::LOGIN_ATTEMPTS,array());
        $attempts = array_values(array_filter(is_array($attempts)?$attempts:array(),static function($t) use ($now,$window) { return is_numeric($t) && $t > $now - $window * MINUTE_IN_SECONDS; }));
        $attempts[]=$now; update_option(self::LOGIN_ATTEMPTS,array_slice($attempts,-500),false);
        $cooldown = self::setting_int(self::LOGIN_COOLDOWN,60,5,1440)*MINUTE_IN_SECONDS;
        // A bot classification alone never triggers an email.
        if (count($attempts) >= max(20, $threshold)) {
            self::send_alert('login_sustained', __('Sustained failed login activity','uviar-security-monitor'), sprintf( /* translators: %1$d: failed login threshold; %2$d: measurement window in minutes. */ __('At least %1$d failed logins within %2$d minutes. Review the event log. Failed attempts do not prove a breach.','uviar-security-monitor'), max(20, $threshold), $window), $cooldown);
        } elseif ('yes' === get_option(self::REPEATED_LOGIN_EMAIL, 'yes') && count($attempts) >= $threshold) {
            self::send_alert('failed_logins', __('Multiple failed login attempts','uviar-security-monitor'), sprintf( /* translators: %1$d: failed login threshold; %2$d: measurement window in minutes. */ __('At least %1$d failed logins within %2$d minutes. Review the event log. Failed attempts do not prove a breach.','uviar-security-monitor'), $threshold, $window), $cooldown);
        }
    }
    public static function login_after_failures($username,$user) {
        $ip=self::login_source(); if ($ip === '') { return; }
        $key=hash_hmac('sha256',$ip,wp_salt('auth'));
        $sources=self::login_sources(); $row=$sources[$key] ?? array();
        $cutoff = time() - self::setting_int(self::LOGIN_WINDOW,10,1,60)*MINUTE_IN_SECONDS;
        $row['times'] = array_filter($row['times'] ?? array(), static function($t) use ($cutoff) { return $t > $cutoff; });
        $row['names'] = array_filter($row['names'] ?? array(), static function($t) use ($cutoff) { return $t > $cutoff; });
        $name=hash_hmac('sha256',strtolower(substr(sanitize_text_field((string)$username),0,100)),wp_salt('auth'));
        if (count($row['times'] ?? array()) >= self::setting_int(self::LOGIN_THRESHOLD,5,2,30) && isset($row['names'][$name])) {
            $count = count($row['times']);
            $source = substr($key,0,12);
            self::record_event('login','login_success_after_failures',array('source'=>$source,'count'=>$count));
            self::send_alert('login_success_' . $key . '_' . $name, __('High priority: successful login after failed attempts','uviar-security-monitor'), sprintf( /* translators: %1$d: failed attempts; %2$s: source code. */ __('A successful login followed %1$d recent failed attempts from source %2$s. Verify whether this login was expected. If not, review the account and revoke its sessions, change its password and enable two-factor authentication. This is not proof of a breach.','uviar-security-monitor'), $count, $source), self::setting_int(self::LOGIN_COOLDOWN,60,5,1440)*MINUTE_IN_SECONDS);
            unset($sources[$key]);
            update_option(self::LOGIN_SOURCES, $sources, false);
        }
    }
    private static function alert_admin($subject, $user_id) {
        if ('yes' !== get_option(self::EMAIL_ALERTS, 'no')) { return; }
        $email = self::recipient();
        if (!is_email($email)) { return; }
        $body = "UVIAR Security heeft een wijziging in beheerdersrechten geregistreerd.\n"
            . "Gebruiker-ID: " . absint($user_id) . "\n"
            . "Website: " . home_url('/') . "\n"
            . "Controleer de gebruikerslijst in WordPress.\n"
            . "Dit is een automatische melding; de wijziging is niet geblokkeerd.";
        self::send_alert('admin_' . absint($user_id), $subject, $body, 10 * MINUTE_IN_SECONDS);
    }
    private static function is_login_alert_key($key) {
        return in_array($key, array('failed_logins', 'login_sustained'), true) || strpos((string) $key, 'login_success_') === 0;
    }
    private static function login_cooldown_status() {
        $cooldowns = get_option(self::ALERT_COOLDOWNS, array());
        $remaining = 0;
        foreach ((array) $cooldowns as $key => $until) {
            if (self::is_login_alert_key($key) && is_numeric($until)) {
                $remaining = max($remaining, (int) $until - time());
            }
        }
        return $remaining > 0 ? sprintf( /* translators: %d: remaining minutes. */ __('Longest remaining login alert cooldown: %d minutes (at page load).', 'uviar-security-monitor'), (int) ceil($remaining / 60)) : __('No active login alert cooldown.', 'uviar-security-monitor');
    }
    private static function send_alert($key, $subject, $body, $cooldown) {
        if ('yes' !== get_option(self::EMAIL_ALERTS, 'no')) { return false; }
        $email = self::recipient();
        if (!is_email($email)) { return false; }
        $now = time();
        $cooldowns = get_option(self::ALERT_COOLDOWNS, array());
        if (!is_array($cooldowns)) { $cooldowns = array(); }
        $cooldowns = array_filter($cooldowns, static function($until) use ($now) {
            return is_numeric($until) && (int) $until > $now;
        });
        if (isset($cooldowns[$key])) { return false; }
        // Store cooldown only when WordPress accepts the message for delivery.
        $sent = wp_mail($email, '[UVIAR Security] ' . $subject,
            $body . "\n\n" . __('Website:','uviar-security-monitor') . " " . home_url('/') .
            "\n" . __('This plugin only records activity; it does not block anything.','uviar-security-monitor'));
        if ($sent) {
            $cooldowns[$key] = $now + absint($cooldown);
            update_option(self::ALERT_COOLDOWNS, $cooldowns, false);
            update_option(self::LAST_ALERT, array('time' => current_time('mysql'), 'subject' => sanitize_text_field($subject)), false);
        }
        return $sent;
    }
    private static function setting_int($name, $default, $min, $max) {
        $value = get_option($name, $default);
        if (!is_numeric($value)) { return $default; }
        return max($min, min($max, (int) $value));
    }
    public static function test_mail() {
        if (!current_user_can('manage_options')) { wp_die('Onvoldoende rechten', '', array('response' => 403)); }
        check_admin_referer('uviar_security_test_mail');
        $recipient = self::recipient();
        $sent = is_email($recipient) && wp_mail($recipient, '[UVIAR Security] Testmelding',
            "Dit is een testmelding van UVIAR Security.\n\nWebsite: " . home_url('/') .
            "\nDe mail is door WordPress aangeboden aan de mailserver. Controleer ook je spammap.");
        wp_safe_redirect(add_query_arg('uviar_notice', $sent ? 'mail_sent' : 'mail_failed', admin_url('admin.php?page=uviar-security')));
        exit;
    }
    public static function save_settings() {
        if (!current_user_can('manage_options')) { wp_die('Onvoldoende rechten', '', array('response' => 403)); }
        check_admin_referer('uviar_security_settings');
        $email_notice = 'saved';
        if (isset($_POST['alert_email'])) {
            $requested = sanitize_email(wp_unslash($_POST['alert_email']));
            $pending = get_option(self::PENDING_EMAIL, array());
            $pending_email = is_array($pending) ? (string) ($pending['email'] ?? '') : '';
            if (!is_email($requested)) {
                $email_notice = 'email_bad_address';
            } elseif (strcasecmp($requested, self::recipient()) === 0) {
                // Returning to the verified address cancels a mistaken pending change.
                if (!empty($pending_email)) {
                    delete_option(self::PENDING_EMAIL);
                    self::record_event('admin', 'alert_email_change_cancelled');
                }
            } elseif (strcasecmp($requested, $pending_email) === 0 && !empty($pending['expires']) && time() <= (int) $pending['expires']) {
                $email_notice = 'email_pending';
            } else {
                $token = wp_generate_password(48, false, false);
                $url = add_query_arg(array('action'=>'uviar_security_verify_email','token'=>$token,'_wpnonce'=>wp_create_nonce('uviar_security_verify_email')), admin_url('admin-post.php'));
                $sent = wp_mail($requested, '[UVIAR Security] Bevestig meldingsadres', "Bevestig dit adres binnen 24 uur door de volgende link te openen terwijl je als beheerder bent ingelogd:\n" . $url . "\n\nHeb je dit niet aangevraagd? Negeer deze mail.");
                if ($sent) {
                    update_option(self::PENDING_EMAIL, array('email'=>$requested, 'hash'=>hash('sha256', $token), 'expires'=>time()+DAY_IN_SECONDS), false);
                    $email_notice = 'email_pending';
                } else {
                    $email_notice = 'email_send_failed';
                }
            }
        }
        // Only change the alert toggle when its settings field is actually part of the submitted form.
        // An absent checkbox alone must not silently disable security notifications.
        if (isset($_POST['email_alerts_present']) && '1' === sanitize_text_field(wp_unslash($_POST['email_alerts_present']))) {
            $alerts_value = isset($_POST['email_alerts']) ? sanitize_text_field(wp_unslash($_POST['email_alerts'])) : 'no';
            update_option(self::EMAIL_ALERTS, 'yes' === $alerts_value ? 'yes' : 'no', false);
        }
        if (isset($_POST['repeated_login_email_present']) && '1' === sanitize_text_field(wp_unslash($_POST['repeated_login_email_present']))) {
            $repeated = isset($_POST['repeated_login_email']) ? sanitize_text_field(wp_unslash($_POST['repeated_login_email'])) : 'no';
            update_option(self::REPEATED_LOGIN_EMAIL, 'yes' === $repeated ? 'yes' : 'no', false);
        }
        $threshold = isset($_POST['login_threshold']) ? absint(wp_unslash($_POST['login_threshold'])) : self::setting_int(self::LOGIN_THRESHOLD, 5, 2, 30);
        $cooldown = isset($_POST['login_cooldown']) ? absint(wp_unslash($_POST['login_cooldown'])) : self::setting_int(self::LOGIN_COOLDOWN, 60, 5, 1440);
        $window = isset($_POST['login_window']) ? absint(wp_unslash($_POST['login_window'])) : self::setting_int(self::LOGIN_WINDOW, 10, 1, 60);
        update_option(self::LOGIN_THRESHOLD, max(2, min(30, $threshold)), false);
        $old_cooldown = self::setting_int(self::LOGIN_COOLDOWN,60,5,1440);
        $new_cooldown = max(5, min(1440, $cooldown));
        if ($old_cooldown !== $new_cooldown) {
            $cooldowns = get_option(self::ALERT_COOLDOWNS, array());
            if (is_array($cooldowns)) {
                foreach ($cooldowns as $key => $until) {
                    if (self::is_login_alert_key($key)) {
                        unset($cooldowns[$key]);
                    }
                }
                update_option(self::ALERT_COOLDOWNS, $cooldowns, false);
            }
        }
        update_option(self::LOGIN_COOLDOWN, $new_cooldown, false);
        update_option(self::LOGIN_WINDOW, max(1, min(60, $window)), false);
        wp_safe_redirect(add_query_arg('uviar_notice', $email_notice, admin_url('admin.php?page=uviar-security')));
        exit;
    }
    private static function core_files() {
        $files = array('wp-login.php', 'wp-settings.php', 'wp-load.php', 'wp-includes/version.php');
        return $files;
    }
    private static function fixture_path() {
        $uploads = wp_upload_dir();
        if (!empty($uploads['error']) || empty($uploads['basedir'])) { return false; }
        return trailingslashit($uploads['basedir']) . self::TEST_FILE;
    }
    private static function monitored_path($relative) {
        return $relative === self::TEST_FILE ? self::fixture_path() : ABSPATH . $relative;
    }
    private static function hashes() {
        $hashes = array();
        foreach (self::core_files() as $relative) {
            $path = self::monitored_path($relative);
            $hashes[$relative] = is_file($path) && is_readable($path) ? hash_file('sha256', $path) : null;
        }
        return $hashes;
    }
    private static function set_baseline() { update_option(self::BASELINE, self::hashes(), false); }
    /** Capture only selected file fingerprints on an explicit administrator logout. */
    public static function absence_logout($user_id = 0) {
        $user_id = absint($user_id);
        if (!$user_id || !user_can($user_id, 'manage_options')) { return; }
        update_user_meta($user_id, self::ABSENCE_META, array(
            'time' => time(), 'hashes' => self::hashes()
        ));
    }
    /** Schedule a deferred comparison; retain the snapshot until a check finishes. */
    public static function absence_login($user_login, $user) {
        if (!$user instanceof WP_User || !user_can($user, 'manage_options')) { return; }
        $snapshot = get_user_meta($user->ID, self::ABSENCE_META, true);
        if (!is_array($snapshot) || empty($snapshot['time']) || !isset($snapshot['hashes']) || !is_array($snapshot['hashes'])) { return; }
        $time = absint($snapshot['time']);
        if ($time > time() || $time < time() - 30 * DAY_IN_SECONDS) {
            update_user_meta($user->ID, self::ABSENCE_STATUS, array('state'=>'failed', 'time'=>time(), 'detail'=>'Beginstatus is ongeldig of verlopen'));
            return;
        }
        $hashes = array();
        foreach (self::core_files() as $file) {
            $value = $snapshot['hashes'][$file] ?? null;
            $hashes[$file] = is_string($value) && preg_match('/^[a-f0-9]{64}$/', $value) ? $value : null;
        }
        $args = array($user->ID, array('time'=>$time, 'hashes'=>$hashes));
        // WordPress rejects duplicate single events within ten minutes. Reuse an existing
        // matching event instead of incorrectly reporting a scheduling failure.
        $existing = wp_next_scheduled(self::ABSENCE_CRON, $args);
        if ($existing) {
            update_user_meta($user->ID, self::ABSENCE_STATUS, array('state'=>'scheduled', 'time'=>min(time(), max(0, (int)$existing - 60)), 'detail'=>'Bestaande controle wordt gebruikt; WP-Cron kan later uitvoeren'));
            return;
        }
        $result = wp_schedule_single_event(time() + 60, self::ABSENCE_CRON, $args, true);
        if (is_wp_error($result) && $result->get_error_code() === 'duplicate_event') {
            // A concurrent request may have scheduled the same check in the meantime.
            $existing = wp_next_scheduled(self::ABSENCE_CRON, $args);
            if ($existing) {
                update_user_meta($user->ID, self::ABSENCE_STATUS, array('state'=>'scheduled', 'time'=>min(time(), max(0, (int)$existing - 60)), 'detail'=>'Bestaande controle wordt gebruikt; WP-Cron kan later uitvoeren'));
                return;
            }
        }
        if (is_wp_error($result) || !$result) {
            // Keep the snapshot, so the admin-side fallback can still perform the check.
            update_user_meta($user->ID, self::ABSENCE_STATUS, array('state'=>'scheduled', 'time'=>time(), 'detail'=>'WP-Cron kon niet plannen; controle volgt bij volgend beheerbezoek na 60 seconden'));
            self::record('scan', 'Afwezigheidscontrole: WP-Cron-planning mislukt voor beheerder (ID ' . $user->ID . '); terugvalcontrole beschikbaar.');
            return;
        }
        update_user_meta($user->ID, self::ABSENCE_STATUS, array('state'=>'scheduled', 'time'=>time(), 'detail'=>'Controle ingepland; WP-Cron kan later uitvoeren'));
    }
    /** WP-Cron can be late on low-traffic test sites. Finish a due check on an administrator visit. */
    public static function check_pending_absence() {
        if (!current_user_can('manage_options')) { return; }
        $id = get_current_user_id();
        $status = get_user_meta($id, self::ABSENCE_STATUS, true);
        if (!is_array($status) || ($status['state'] ?? '') !== 'scheduled') { return; }
        $snapshot = get_user_meta($id, self::ABSENCE_META, true);
        if (!is_array($snapshot) || !isset($snapshot['hashes'], $snapshot['time'])) {
            update_user_meta($id, self::ABSENCE_STATUS, array('state'=>'failed','time'=>time(),'detail'=>'Beginmeting ontbreekt'));
            self::record_event('scan', 'absence_missing_baseline');
            return;
        }
        if (time() < absint($status['time'] ?? 0) + 60) { return; }
        $args = array($id, array('time'=>absint($snapshot['time']), 'hashes'=>$snapshot['hashes']));
        wp_clear_scheduled_hook(self::ABSENCE_CRON, $args);
        self::absence_compare($id, $args[1]);
    }
    /** Reports observed differences, not an attacker identity or exact modification time. */
    public static function absence_compare($user_id, $snapshot) {
        if (!is_array($snapshot) || !isset($snapshot['hashes']) || !is_array($snapshot['hashes'])) { return; }
        $user_id = absint($user_id);
        if (!$user_id || !user_can($user_id, 'manage_options')) { return; }
        // Ignore stale or already completed scheduled events, preventing duplicate logs.
        $stored = get_user_meta($user_id, self::ABSENCE_META, true);
        if (!is_array($stored) || absint($stored['time'] ?? 0) !== absint($snapshot['time'] ?? 0)) { return; }
        $status = get_user_meta($user_id, self::ABSENCE_STATUS, true);
        if (is_array($status) && ($status['state'] ?? '') === 'completed') { return; }
        $current = self::hashes();
        $differences = 0;
        foreach (self::core_files() as $file) {
            $old = $snapshot['hashes'][$file] ?? null;
            $new = $current[$file] ?? null;
            if (is_string($old) && is_string($new) && hash_equals($old, $new)) { continue; }
            if ($old === null && $new === null) { continue; }
            $reason = $new === null ? 'ontbreekt of is niet leesbaar' : ($old === null ? 'was eerder niet leesbaar of ontbrak' : 'inhoud gewijzigd');
            self::record('file', 'Afwezigheidscontrole: ' . $file . ' ' . $reason . ' sinds uitloggen van beheerder (ID ' . $user_id . '). Oorzaak en uitvoerder onbekend.');
            // Alert on a change observed during this absence. A per-file fingerprint
            // limits repeated messages without suppressing a genuinely new change.
            $fingerprint = hash('sha256', $file . '|' . $reason . '|' . (is_string($new) ? $new : 'missing'));
            self::send_alert('absence_file_' . $fingerprint,
                'Bestandswijziging tijdens afwezigheid',
                'Bestand: ' . $file . "\nStatus: " . $reason .
                "\nEr is een verschil vastgesteld sinds het uitloggen van beheerder (ID " . $user_id . ")." .
                "\nOorzaak en uitvoerder zijn onbekend. Controleer of deze wijziging legitiem is.",
                DAY_IN_SECONDS);
            $differences++;
        }
        // One concise completion event per completed comparison; never changes monitored files.
        self::record('scan', 'Afwezigheidscontrole voltooid voor beheerder (ID ' . $user_id . '): ' . ($differences === 0 ? 'geen afwijkingen gevonden in ' . count(self::core_files()) . ' gecontroleerde bestanden.' : $differences . ' afwijking(en) gevonden in ' . count(self::core_files()) . ' gecontroleerde bestanden.'));
        update_user_meta($user_id, self::ABSENCE_STATUS, array('state'=>'completed', 'time'=>time(), 'detail'=>$differences . ' afwijking(en)'));
        $stored = get_user_meta($user_id, self::ABSENCE_META, true);
        if (is_array($stored) && isset($stored['time']) && absint($stored['time']) === absint($snapshot['time'] ?? 0)) { delete_user_meta($user_id, self::ABSENCE_META); }
    }

    public static function scan($source = 'automatisch (WP-Cron)') {
        $started_at = microtime(true);
        $memory_before = memory_get_usage(true);
        $peak_before = memory_get_peak_usage(true);
        try {
        $baseline = get_option(self::BASELINE, array());
        if (!is_array($baseline) || !$baseline) {
            self::set_baseline();
            update_option(self::LAST_SCAN, array('time'=>current_time('mysql'),'status'=>'reference_created','checked'=>0), false);
            self::record_event('scan', 'initial_baseline_created_source', array('source' => $source));
            return;
        }
        $state = get_option(self::FILE_ALERT_STATE, array());
        if (!is_array($state)) { $state = array(); }
        $changed = 0;
        foreach (self::core_files() as $relative) {
            $path = self::monitored_path($relative);
            $exists = is_file($path);
            $readable = $exists && is_readable($path);
            $hash = $readable ? hash_file('sha256', $path) : false;
            $known = array_key_exists($relative, $baseline);
            if (!$exists) {
                $reason = 'missing';
            } elseif (!$readable || false === $hash) {
                $reason = 'not readable';
            } elseif (!$known || !is_string($baseline[$relative]) || !preg_match('/^[a-f0-9]{64}$/', $baseline[$relative])) {
                $reason = 'no valid baseline available';
            } elseif (!hash_equals($baseline[$relative], $hash)) {
                $reason = 'content changed (SHA-256 mismatch)';
            } else {
                $reason = null;
            }
            if (null !== $reason) {
                $changed++;
                $fingerprint = hash('sha256', $relative . '|' . $reason . '|' . (is_string($hash) ? $hash : ''));
                if (($state[$relative] ?? '') !== $fingerprint) {
                    self::record_event('file', 'file_difference', array('scope' => ($relative === self::TEST_FILE ? 'test' : 'core'), 'reason' => $reason, 'file' => $relative));
                    self::send_alert('file_' . md5($relative . '|' . $reason . '|' . (string) $hash),
                        ($relative === self::TEST_FILE ? 'Test file difference' : 'WordPress core file difference'),
                        'File: ' . $relative . "\nStatus: " . $reason .
                        "\nCheck whether this was caused by a legitimate WordPress update.",
                        DAY_IN_SECONDS);
                    $state[$relative] = $fingerprint;
                }
            } else {
                if (isset($state[$relative])) { self::record_event('file', 'file_difference_resolved', array('file' => $relative)); }
                unset($state[$relative]);
            }
        }
        update_option(self::FILE_ALERT_STATE, $state, false);
        update_option(self::LAST_SCAN, array('time'=>current_time('mysql'),'status'=>$changed ? 'differences' : 'completed','checked'=>count(self::core_files()),'differences'=>$changed,'source'=>$source), false);
        self::record_event('scan', 'core_scan_completed', array('source' => $source, 'checked' => count(self::core_files()), 'differences' => $changed));
        } finally {
            // Peak is process-wide: the difference is indicative, not exact scan-only RAM.
            update_option(self::LAST_PERFORMANCE, array(
                'time' => current_time('mysql'),
                'duration_ms' => round((microtime(true) - $started_at) * 1000, 1),
                'memory_delta_bytes' => memory_get_usage(true) - $memory_before,
                'peak_increase_bytes' => max(0, memory_get_peak_usage(true) - $peak_before),
            ), false);
        }
    }
    public static function manual_scan() {
        if (!current_user_can('manage_options')) { wp_die('Onvoldoende rechten', '', array('response' => 403)); }
        check_admin_referer('uviar_security_scan');
        self::scan('manual');
        wp_safe_redirect(add_query_arg('uviar_notice', 'scanned', admin_url('admin.php?page=uviar-security')));
        exit;
    }
    public static function reset_baseline() {
        if (!current_user_can('manage_options')) { wp_die('Onvoldoende rechten', '', array('response' => 403)); }
        check_admin_referer('uviar_security_reset');
        self::set_baseline();
        delete_option(self::FILE_ALERT_STATE);
        self::record_event('scan', 'baseline_reset');
        wp_safe_redirect(add_query_arg('uviar_notice', 'reset', admin_url('admin.php?page=uviar-security')));
        exit;
    }
    public static function welcome_done() {
        if (!current_user_can('manage_options')) { wp_die(esc_html__('Access denied.', 'uviar-security-monitor')); }
        check_admin_referer('uviar_security_welcome_done');
        update_option(self::WELCOME_SEEN, 'yes', false);
        wp_safe_redirect(admin_url('admin.php?page=uviar-security'));
        exit;
    }
    public static function menu() {
        add_menu_page('UVIAR Security', 'UVIAR Security', 'manage_options', 'uviar-security', array(__CLASS__, 'page'), 'dashicons-shield-alt', 58);
    }
    public static function enqueue_assets($hook_suffix) {
        if ('toplevel_page_uviar-security' !== $hook_suffix || !current_user_can('manage_options')) { return; }
        wp_enqueue_style('uviar-security-admin', plugin_dir_url(UVIAR_SECURITY_PATH . 'uviar-security.php') . 'assets/admin.css', array(), UVIAR_SECURITY_VERSION);
        wp_enqueue_script('uviar-security-admin', plugin_dir_url(UVIAR_SECURITY_PATH . 'uviar-security.php') . 'assets/admin.js', array(), UVIAR_SECURITY_VERSION, true);
        wp_localize_script('uviar-security-admin', 'uviarSecurityI18n', array(
            /* translators: 1: first event number, 2: last event number, 3: total number of events. */
            'showing' => __('Showing %1$d–%2$d of %3$d', 'uviar-security-monitor'),
            'no_events' => __('0 events', 'uviar-security-monitor'),
            'csv_date_time' => __('Date & time', 'uviar-security-monitor'),
            'csv_level' => __('Level', 'uviar-security-monitor'),
            'csv_event' => __('Event', 'uviar-security-monitor'),
            'csv_details' => __('Details', 'uviar-security-monitor'),
        ));
    }
    private static function display_message($event) {
        if (is_array($event) && !empty($event['code'])) {
            $code = sanitize_key((string) $event['code']);
            $a = isset($event['args']) && is_array($event['args']) ? $event['args'] : array();
            switch ($code) {
                case 'core_scan_completed':
                    $source = ('manual' === ($a['source'] ?? '')) ? __('manual', 'uviar-security-monitor') : __('scheduled', 'uviar-security-monitor');
                    return sprintf( /* translators: %1$s: scan source; %2$d: files checked; %3$d: differences. */ __('Selected core-file scan (%1$s) completed: %2$d files checked, %3$d difference(s).', 'uviar-security-monitor'), $source, absint($a['checked'] ?? 0), absint($a['differences'] ?? 0));
                case 'file_difference':
                    $scope = ('test' === ($a['scope'] ?? '')) ? __('Test file', 'uviar-security-monitor') : __('WordPress core file', 'uviar-security-monitor');
                    return sprintf( /* translators: %1$s: scope; %2$s: reason; %3$s: file. */ __('%1$s %2$s: %3$s', 'uviar-security-monitor'), $scope, (string) ($a['reason'] ?? ''), (string) ($a['file'] ?? ''));
                case 'file_difference_resolved': return sprintf( /* translators: %s: file path. */ __('Previous difference resolved: file matches the baseline again: %s', 'uviar-security-monitor'), (string) ($a['file'] ?? ''));
                case 'baseline_reset': return __('Checked file contents trusted by administrator as the new baseline; previous differences accepted.', 'uviar-security-monitor');
                case 'login_behavior': return sprintf( /* translators: %1$s: source code; %2$d: failures; %3$d: window in minutes; %4$d: rapid failures; %5$d: distinct identifiers; %6$s: risk description. */ __('Source %1$s: %2$d failed attempts within %3$d minutes; %4$d in 10 seconds; %5$d distinct login identifiers. %6$s','uviar-security-monitor'), $a['source'] ?? '', absint($a['count'] ?? 0), absint($a['window'] ?? 0), absint($a['rapid'] ?? 0), absint($a['names'] ?? 0), ($a['risk'] ?? '') === 'high' ? __('Possible automation; investigate.','uviar-security-monitor') : (($a['risk'] ?? '') === 'warning' ? __('Repeated failures; origin uncertain.','uviar-security-monitor') : __('Limited activity; origin uncertain.','uviar-security-monitor')));
                case 'login_success_after_failures': return sprintf( /* translators: %1$d: failures; %2$s: source code. */ __('Successful login after %1$d recent failures from source %2$s. Verify whether this was expected.','uviar-security-monitor'),absint($a['count'] ?? 0),$a['source'] ?? '');
                case 'failed_login_detected': return __('Failed login attempt detected; further attempts are summarized', 'uviar-security-monitor');
                case 'failed_login_threshold': return sprintf( /* translators: %1$d: threshold; %2$d: window in minutes. */ __('Failed login threshold reached: %1$d within %2$d minutes', 'uviar-security-monitor'), absint($a['threshold'] ?? 0), absint($a['window'] ?? 0));
                case 'admin_created': return sprintf( /* translators: %d: user ID. */ __('Administrator account created: user ID %d', 'uviar-security-monitor'), absint($a['user_id'] ?? 0));
                case 'admin_granted': return sprintf( /* translators: %d: user ID. */ __('Administrator privileges granted to user ID %d', 'uviar-security-monitor'), absint($a['user_id'] ?? 0));
                case 'alert_email_verified': return __('Security alert email address verified and changed.', 'uviar-security-monitor');
                case 'alert_email_change_cancelled': return __('Unverified alert email change cancelled; active address unchanged.', 'uviar-security-monitor');
                case 'initial_baseline_created': return __('Initial baseline created from current files; this does not confirm that these files are safe.', 'uviar-security-monitor');
                case 'initial_baseline_created_source': return sprintf( /* translators: %s: scan source. */ __('Initial baseline created from current files (%s); this is not proof that they are safe. No comparison was performed yet.', 'uviar-security-monitor'), (string) ($a['source'] ?? ''));
                case 'absence_missing_baseline': return __('Absence check failed: starting baseline is missing.', 'uviar-security-monitor');
            }
        }
        $message = is_array($event) ? (string) ($event['message'] ?? '') : (string) $event;
        $translations = array(
            'Selected core-file scan completed' => __('Selected core-file scan completed', 'uviar-security-monitor'),
            'File baseline reset by an administrator' => __('File baseline reset by an administrator', 'uviar-security-monitor'),
            'Initial file baseline created' => __('Initial file baseline created', 'uviar-security-monitor'),
        );
        if (isset($translations[$message])) { return $translations[$message]; }
        return $message;
    }
    public static function page() {
        if (!current_user_can('manage_options')) { return; }
        if (get_option('uviar_messages_consent', 'no') === 'yes' && !get_transient('uviar_messages_poll')) { self::fetch_messages(); }
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only welcome-screen display flag; no state is changed.
        if ('yes' !== get_option(self::WELCOME_SEEN, 'no') && !isset($_GET['uviar_skip_welcome'])) {
            echo '<div class="wrap" style="max-width:800px"><div style="background:#171717;color:#e9c779;padding:28px;border-radius:12px;margin-top:22px"><h1 style="color:#e9c779;letter-spacing:3px">U V I A R SECURITY</h1><p style="color:#fff;font-size:16px">' . esc_html__('Welcome to your security monitor.', 'uviar-security-monitor') . '</p></div>';
            echo '<div style="background:#fff;padding:25px;margin-top:16px;border:1px solid #ddd;border-radius:10px"><h2>' . esc_html__('What does the plugin do?', 'uviar-security-monitor') . '</h2><p>Registreert mislukte inlogpogingen, wijzigingen in beheerdersrechten en geselecteerde WordPress-kernbestanden.</p><h2>' . esc_html__('Default settings', 'uviar-security-monitor') . '</h2><p>5 mislukte pogingen binnen 10 minuten; 60 minuten afkoeltijd. Maximaal 150 gebeurtenissen, met automatische opschoning na 30 dagen.</p><p><strong>E-mailwaarschuwingen staan standaard uit.</strong> Je kunt ze op het dashboard inschakelen.</p><p>De plugin monitort alleen en blokkeert geen inlogpogingen. Hij garandeert geen volledige bescherming.</p>';
            echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '"><input type="hidden" name="action" value="uviar_security_welcome_done">';
            wp_nonce_field('uviar_security_welcome_done');
            submit_button(__('Go to security dashboard', 'uviar-security-monitor'), 'primary', 'submit', false);
            echo '</form></div></div>';
            return;
        }

        $events = self::prune_events();
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only dashboard filter.
        $filter = isset($_GET['uviar_filter']) ? sanitize_key(wp_unslash($_GET['uviar_filter'])) : 'all';
        if (!in_array($filter, array('all', 'login', 'admin', 'file', 'scan'), true)) { $filter = 'all'; }
        $logins = 0; $admins = 0; $files = 0; $today_count = 0;
        $today = wp_date('Y-m-d');
        foreach ($events as $event) {
            if (isset($event['time']) && substr(self::event_time($event), 0, 10) === $today && in_array(($event['type'] ?? ''), array('login', 'admin', 'file'), true)) { $today_count++; }
            if (($event['type'] ?? '') === 'login') { $logins++; }
            if (($event['type'] ?? '') === 'admin') { $admins++; }
            if (($event['type'] ?? '') === 'file') { $files++; }
        }
        $alerts_enabled = 'yes' === get_option(self::EMAIL_ALERTS, 'no');
        $last_alert = get_option(self::LAST_ALERT, array());
        if (!is_array($last_alert)) { $last_alert = array(); }
        // UVIAR CSS is loaded through wp_enqueue_style().
        echo '<div class="wrap uviar-security-wrap">';
        echo '<div class="uviar-security-hero"><h1>U V I A R &nbsp; SECURITY <small style="font-size:13px;color:#d8c399">v' . esc_html(UVIAR_SECURITY_VERSION) . '</small></h1><p>' . esc_html__('Security dashboard for your WordPress website', 'uviar-security-monitor') . '</p></div>';
        // phpcs:disable WordPress.Security.NonceVerification.Recommended -- Read-only status notice after a nonce-protected admin-post action.
        if (isset($_GET['uviar_notice']) && in_array(sanitize_key(wp_unslash($_GET['uviar_notice'])), array('scanned', 'reset', 'saved', 'mail_sent', 'mail_failed', 'cleared', 'email_verified', 'email_invalid', 'email_pending', 'email_send_failed', 'email_bad_address'), true)) {
            echo '<div role="status" class="uviar-security-feedback uviar-security-feedback-' . (sanitize_key(wp_unslash($_GET['uviar_notice'])) === 'mail_failed' || in_array(sanitize_key(wp_unslash($_GET['uviar_notice'])), array('email_send_failed','email_bad_address','email_invalid'), true) ? 'error' : 'success') . '"><p>' . esc_html(sanitize_key(wp_unslash($_GET['uviar_notice'])) === 'mail_sent' ? __('Test email submitted to the mail server. Check spam as well; delivery is not guaranteed.', 'uviar-security-monitor') : (sanitize_key(wp_unslash($_GET['uviar_notice'])) === 'mail_failed' ? __('WordPress could not submit the test email. Check the mail settings.', 'uviar-security-monitor') : (sanitize_key(wp_unslash($_GET['uviar_notice'])) === 'email_verified' ? __('Notification address confirmed.', 'uviar-security-monitor') : (sanitize_key(wp_unslash($_GET['uviar_notice'])) === 'email_invalid' ? __('Confirmation link invalid or expired.', 'uviar-security-monitor') : (sanitize_key(wp_unslash($_GET['uviar_notice'])) === 'email_pending' ? __('Confirmation email requested. Check the new address and confirm through the link; until then the old address remains active.', 'uviar-security-monitor') : (sanitize_key(wp_unslash($_GET['uviar_notice'])) === 'email_send_failed' ? __('The confirmation email could not be submitted to the mail server. The notification address was not changed.', 'uviar-security-monitor') : (sanitize_key(wp_unslash($_GET['uviar_notice'])) === 'email_bad_address' ? __('Enter a valid email address.', 'uviar-security-monitor') : __('Action completed.', 'uviar-security-monitor')))))))) . '</p></div>';
        }
        // phpcs:enable WordPress.Security.NonceVerification.Recommended
        echo '<nav class="uviar-security-tabs" aria-label="' . esc_attr__('Security dashboard', 'uviar-security-monitor') . '"><button type="button" class="uviar-security-tab" data-uv-tab="overview" aria-selected="true">' . esc_html__('Overview', 'uviar-security-monitor') . '</button><button type="button" class="uviar-security-tab" data-uv-tab="events" aria-selected="false">' . esc_html__('Event log', 'uviar-security-monitor') . '</button><button type="button" class="uviar-security-tab" data-uv-tab="scans" aria-selected="false">Scans</button><button type="button" class="uviar-security-tab" data-uv-tab="settings" aria-selected="false">' . esc_html__('Settings', 'uviar-security-monitor') . '</button><button type="button" class="uviar-security-tab" data-uv-tab="help" aria-selected="false">' . esc_html__('Help', 'uviar-security-monitor') . '</button><button type="button" class="uviar-security-tab" data-uv-tab="messages" aria-selected="false"><span class="dashicons dashicons-email-alt" aria-hidden="true"></span> ' . esc_html__('Messages', 'uviar-security-monitor') . wp_kses(self::messages_badge(), array('span' => array('class' => true))) . '</button></nav>';
        self::render_overview($events, $alerts_enabled, $last_alert, $today_count);
        self::render_scan_page($events);
        self::render_help_page();
        self::render_messages_page();
        echo '<section class="uviar-security-panel" data-uv-panel="settings" aria-label="' . esc_attr__('Settings', 'uviar-security-monitor') . '" hidden>';
        echo '<div class="uvsettings"><nav class="uvsettings-nav" aria-label="' . esc_attr__('Settings categories', 'uviar-security-monitor') . '">';
        foreach (array('general'=>__('General', 'uviar-security-monitor'),'login'=>__('Login security', 'uviar-security-monitor'),'users'=>__('Users', 'uviar-security-monitor'),'files'=>__('File integrity', 'uviar-security-monitor'),'scans'=>'Scans','alerts'=>__('Notifications', 'uviar-security-monitor'),'logs'=>__('Event log', 'uviar-security-monitor'),'performance'=>__('Performance', 'uviar-security-monitor'),'advanced'=>__('Advanced', 'uviar-security-monitor')) as $id=>$label) {
            echo '<button type="button" class="uvsettings-link" data-uv-settings-link="'.esc_attr($id).'" aria-selected="'.esc_attr($id==='general'?'true':'false').'">'.esc_html($label).'</button>';
        }
        echo '</nav><div class="uvsettings-content">';
        echo '<form id="uvsettings-form" method="post" action="'.esc_url(admin_url('admin-post.php')).'"><input type="hidden" name="action" value="uviar_security_settings">';
        wp_nonce_field('uviar_security_settings');
        echo '<input type="hidden" name="email_alerts_present" value="1">';
        echo '<div class="uvsettings-pane" data-uv-settings-pane="general"><h2>' . esc_html__('⚙ General settings', 'uviar-security-monitor') . '</h2><p>' . esc_html__('UVIAR Security detects and alerts. The plugin does not block visitors or repair files.', 'uviar-security-monitor') . '</p>';
        echo '<div class="uvsettings-item"><div><strong>' . esc_html__('Monitor status', 'uviar-security-monitor') . '</strong><p>' . esc_html__('The security monitor is active while the WordPress plugin is enabled.', 'uviar-security-monitor') . '</p></div><span class="uvsettings-status">' . esc_html__('● Active', 'uviar-security-monitor') . '</span></div>';
        echo '<div class="uvsettings-item"><div><strong>' . esc_html__('Security level', 'uviar-security-monitor') . '</strong><p>' . esc_html__('No artificial security score: the current version has no configurable scan profiles.', 'uviar-security-monitor') . '</p></div><span>' . esc_html__('Default', 'uviar-security-monitor') . '</span></div>';
        echo '<div class="uvsettings-item"><div><strong>' . esc_html__('Dashboard display', 'uviar-security-monitor') . '</strong><p>' . esc_html__('The current dashboard components are fixed. Customizable widgets may be added later.', 'uviar-security-monitor') . '</p></div><span>' . esc_html__('Default', 'uviar-security-monitor') . '</span></div></div>';
        echo '<div class="uvsettings-pane" data-uv-settings-pane="login" hidden><h2>' . esc_html__('♙ Login security', 'uviar-security-monitor') . '</h2><p>' . esc_html__('Configure when failed login alerts are sent. No accounts are blocked.', 'uviar-security-monitor') . '</p>';
        echo '<div class="uvsettings-item"><label for="uviar-threshold"><strong>' . esc_html__('Alert after failed attempts', 'uviar-security-monitor') . '</strong> <span class="uv-help-tip" tabindex="0" role="note" title="' . esc_attr__('The number of failed login attempts before a threshold alert can occur.', 'uviar-security-monitor') . '" aria-label="' . esc_attr__('Explanation: The number of failed login attempts before a threshold alert can occur.', 'uviar-security-monitor') . '">ⓘ</span><p>' . esc_html__('From 2 to 30 failed attempts.', 'uviar-security-monitor') . '</p></label><input id="uviar-threshold" type="number" min="2" max="30" name="login_threshold" value="'.esc_attr((string) self::setting_int(self::LOGIN_THRESHOLD,5,2,30)).'" required></div>';
        echo '<div class="uvsettings-item"><label for="uviar-window"><strong>' . esc_html__('Measurement window (minutes)', 'uviar-security-monitor') . '</strong> <span class="uv-help-tip" tabindex="0" role="note" title="' . esc_attr__('Failed login attempts are counted within this period.', 'uviar-security-monitor') . '" aria-label="' . esc_attr__('Explanation: Failed login attempts are counted within this period.', 'uviar-security-monitor') . '">ⓘ</span><p>' . esc_html__('From 1 to 60 minutes.', 'uviar-security-monitor') . '</p></label><input id="uviar-window" type="number" min="1" max="60" name="login_window" value="'.esc_attr((string) self::setting_int(self::LOGIN_WINDOW,10,1,60)).'" required></div>';
        echo '<div class="uvsettings-item"><label for="uviar-cooldown"><strong>' . esc_html__('Alert cooldown (minutes)', 'uviar-security-monitor') . '</strong> <span class="uv-help-tip" tabindex="0" role="note" title="' . esc_attr__('Limits repeated alerts; does not block login attempts.', 'uviar-security-monitor') . '" aria-label="' . esc_attr__('Explanation: Limits repeated alerts; does not block login attempts.', 'uviar-security-monitor') . '">ⓘ</span><p>' . esc_html__('Limits repeated alerts, not login attempts.', 'uviar-security-monitor') . '</p></label><input id="uviar-cooldown" type="number" min="5" max="1440" name="login_cooldown" value="'.esc_attr((string) self::setting_int(self::LOGIN_COOLDOWN,60,5,1440)).'" required></div><p>' . esc_html(self::login_cooldown_status()) . '</p></div>';
        echo '<div class="uvsettings-pane" data-uv-settings-pane="users" hidden><h2>' . esc_html__('♙ Users', 'uviar-security-monitor') . '</h2><p>' . esc_html__('The plugin records relevant administrator changes. User permissions are not changed automatically.', 'uviar-security-monitor') . '</p><div class="uvsettings-item"><div><strong>' . esc_html__('Administrator monitor', 'uviar-security-monitor') . '</strong><p>' . esc_html__('The existing user monitor remains active.', 'uviar-security-monitor') . '</p></div><span class="uvsettings-status">' . esc_html__('● Active', 'uviar-security-monitor') . '</span></div></div>';
        echo '<div class="uvsettings-pane" data-uv-settings-pane="files" hidden><h2>' . esc_html__('▤ File integrity', 'uviar-security-monitor') . '</h2><p>' . esc_html__('Four selected WordPress core files are checked for changes. This is not a full malware scan.', 'uviar-security-monitor') . '</p><div class="uvsettings-item"><div><strong>' . esc_html__('Selected core files', 'uviar-security-monitor') . '</strong><p>'.esc_html(implode(', ',self::core_files())).'</p></div><span>' . esc_html__('4 files', 'uviar-security-monitor') . '</span></div><p>' . esc_html__('Set a new baseline only after reviewing the files.', 'uviar-security-monitor') . '</p></div>';
        $next_daily_scan = wp_next_scheduled(self::CRON);
        $scan_status = $next_daily_scan ? __('● Scheduled', 'uviar-security-monitor') : __('⚠ Not scheduled', 'uviar-security-monitor');
        $scan_detail = $next_daily_scan
            ? sprintf( /* translators: %s: scheduled date and time. */ __('Next scheduled start: %s (WordPress timezone). WP-Cron may run later.', 'uviar-security-monitor'), wp_date('d-m-Y H:i', $next_daily_scan))
            : __('No daily WP-Cron task was found. The automatic scan may not run. Deactivate and reactivate the plugin to restore the schedule.', 'uviar-security-monitor');
        echo '<div class="uvsettings-pane" data-uv-settings-pane="scans" hidden><h2>↻ Scans</h2><p>' . esc_html__('File checks run daily through WP-Cron. The exact time is not guaranteed because WP-Cron depends on website activity.', 'uviar-security-monitor') . '</p><div class="uvsettings-item"><div><strong>' . esc_html__('Automatic file check', 'uviar-security-monitor') . '</strong><p>' . esc_html__('Daily check of selected core files.', 'uviar-security-monitor') . '</p><p>' . esc_html($scan_detail) . '</p></div><span class="uvsettings-status">' . esc_html($scan_status) . '</span></div><p>' . sprintf( /* translators: %s: WordPress timezone. */ esc_html__('Timezone: %s. For a manual check, use the button at the bottom of this page.', 'uviar-security-monitor'), esc_html(wp_timezone_string())) . '</p></div>';
        $pending_address = get_option(self::PENDING_EMAIL, array());
        $pending_valid = is_array($pending_address) && is_email($pending_address['email'] ?? '') && !empty($pending_address['expires']) && time() <= (int) $pending_address['expires'];
        $display_address = $pending_valid ? $pending_address['email'] : self::recipient();
        echo '<div class="uvsettings-pane" data-uv-settings-pane="alerts" hidden><h2>' . esc_html__('✉ Notifications', 'uviar-security-monitor') . '</h2><p>' . esc_html__('Alerts are sent to the verified notification address, or otherwise to the WordPress administrator address. Delivery is not guaranteed.', 'uviar-security-monitor') . '</p><div class="uvsettings-item"><label for="uvsettings-alerts"><strong>' . esc_html__('Email alerts', 'uviar-security-monitor') . '</strong><p>' . esc_html__('For suspicious login attempts, administrator changes, and relevant file changes.', 'uviar-security-monitor') . '</p></label><input id="uvsettings-alerts" type="checkbox" name="email_alerts" value="yes" '.checked(get_option(self::EMAIL_ALERTS,'no'),'yes',false).'></div>' . '<input type="hidden" name="repeated_login_email_present" value="1"><div class="uvsettings-item"><label for="uviar-repeated-email"><strong>' . esc_html__('Email for repeated failed logins','uviar-security-monitor') . '</strong><p>' . esc_html__('Optional threshold alerts. Sustained activity and successful logins after suspicious attempts still trigger alerts when general email alerts are enabled. Possible automation alone does not trigger an email.','uviar-security-monitor') . '</p></label><input id="uviar-repeated-email" type="checkbox" name="repeated_login_email" value="yes" ' . checked(get_option(self::REPEATED_LOGIN_EMAIL,'yes'),'yes',false) . '></div>' . '<div class="uvsettings-item"><label for="uv-alert-email"><strong>' . esc_html__('Notification address', 'uviar-security-monitor') . '</strong><p>' . esc_html__('Active address:', 'uviar-security-monitor') . ' '.esc_html(self::recipient()).'</p>'.($pending_valid ? '<p><strong>' . esc_html__('Awaiting confirmation:', 'uviar-security-monitor') . '</strong> '.esc_html($pending_address['email']).' (tot '.esc_html(wp_date('d-m-Y H:i', (int) $pending_address['expires'])).'). ' . esc_html__('Check the inbox for this address.', 'uviar-security-monitor') . '</p>' : '').'</label><input id="uv-alert-email" type="email" name="alert_email" value="'.esc_attr($display_address).'" autocomplete="email"></div><p>' . esc_html__('A new address becomes active only after confirmation through the link in the email. Test email is sent to the active address.', 'uviar-security-monitor') . '</p></div>';
        echo '<div class="uvsettings-pane" data-uv-settings-pane="logs" hidden><h2>' . esc_html__('☷ Event log', 'uviar-security-monitor') . '</h2><p>' . esc_html__('Log data is automatically limited to keep the database small.', 'uviar-security-monitor') . '</p><div class="uvsettings-item"><div><strong>' . esc_html__('Retention period', 'uviar-security-monitor') . '</strong><p>' . esc_html__('Older events are removed automatically.', 'uviar-security-monitor') . '</p></div><span>' . esc_html__('30 days', 'uviar-security-monitor') . '</span></div><div class="uvsettings-item"><div><strong>' . esc_html__('Maximum number of events', 'uviar-security-monitor') . '</strong><p>' . esc_html__('The event log retains at most this number of events.', 'uviar-security-monitor') . '</p></div><span>150</span></div><p>' . esc_html__('Use the Event log tab to search, export, or clear events.', 'uviar-security-monitor') . '</p></div>';
        $perf = get_option(self::LAST_PERFORMANCE, array());
        echo '<div class="uvsettings-pane" data-uv-settings-pane="performance" hidden><h2>' . esc_html__('↗ Performance', 'uviar-security-monitor') . '</h2><p>' . esc_html__('The plugin keeps a limited event log and uses WP-Cron for scheduled file checks.', 'uviar-security-monitor') . '</p>';
        if (is_array($perf) && isset($perf['duration_ms'], $perf['peak_increase_bytes'], $perf['time'])) {
            echo '<div class="uvsettings-item"><div><strong>' . esc_html__('Last file scan', 'uviar-security-monitor') . '</strong><p>' . esc_html__('Measured at:', 'uviar-security-monitor') . ' ' . esc_html($perf['time']) . ' ' . esc_html__('(WordPress timezone)', 'uviar-security-monitor') . '</p><p>' . esc_html__('Execution time:', 'uviar-security-monitor') . ' <strong>' . esc_html(number_format_i18n((float) $perf['duration_ms'], 1)) . ' ms</strong></p><p>' . esc_html__('Additional peak memory during the scan:', 'uviar-security-monitor') . ' <strong>' . esc_html(size_format((int) $perf['peak_increase_bytes'])) . '</strong></p><p>' . esc_html__('Memory difference after completion:', 'uviar-security-monitor') . ' <strong>' . esc_html(size_format(abs((int) ($perf['memory_delta_bytes'] ?? 0)))) . '</strong> (' . (((int) ($perf['memory_delta_bytes'] ?? 0)) < 0 ? esc_html__('decrease', 'uviar-security-monitor') : esc_html__('increase or unchanged', 'uviar-security-monitor')) . ')</p><p>' . esc_html__('Note: peak memory applies to the entire PHP request. A value of 0 does not mean the scan used no memory. This is not a measurement of total server load.', 'uviar-security-monitor') . '</p></div></div>';
        } else {
            echo '<div class="uvsettings-item"><div><strong>' . esc_html__('Last file scan', 'uviar-security-monitor') . '</strong><p>' . esc_html__('No performance measurement available yet. Run a manual scan.', 'uviar-security-monitor') . '</p></div><span>' . esc_html__('Not measured', 'uviar-security-monitor') . '</span></div>';
        }
        echo '</div>';
        echo '<div class="uvsettings-pane" data-uv-settings-pane="advanced" hidden><h2>' . esc_html__('☷ Advanced', 'uviar-security-monitor') . '</h2><p>' . esc_html__('Sensitive actions require separate confirmation. UVIAR Security never modifies files automatically.', 'uviar-security-monitor') . '</p><p>' . esc_html__('Resetting the baseline means the current file contents become the new reference. Do not do this before you have reviewed the changes.', 'uviar-security-monitor') . '</p></div>';
        echo '<div class="uvsettings-footer" data-uv-editable-only><span>' . esc_html__('Changes are applied only after saving.', 'uviar-security-monitor') . '</span><button type="submit" class="button button-primary">' . esc_html__('Save settings', 'uviar-security-monitor') . '</button></div></form>';
        echo '<div class="uvsettings-tools" data-uv-tools="alerts" hidden><h3>' . esc_html__('Test email delivery', 'uviar-security-monitor') . '</h3><form method="post" action="'.esc_url(admin_url('admin-post.php')).'"><input type="hidden" name="action" value="uviar_security_test_mail">';
        wp_nonce_field('uviar_security_test_mail'); submit_button(__('Send test email', 'uviar-security-monitor'),'secondary','submit',false); echo '</form></div>';
        echo '<div class="uvsettings-tools" data-uv-tools="files" hidden><h3>' . esc_html__('File baseline', 'uviar-security-monitor') . '</h3><form method="post" action="'.esc_url(admin_url('admin-post.php')).'" onsubmit="return confirm(\'' . esc_js(__('Continue only if you have reviewed the changes. Reset the baseline?', 'uviar-security-monitor')) . '\');"><input type="hidden" name="action" value="uviar_security_reset">';
        wp_nonce_field('uviar_security_reset'); echo '<p><label><input type="checkbox" required> ' . esc_html__('I have reviewed the files and understand that the current contents will become the new baseline.', 'uviar-security-monitor') . '</label></p>'; submit_button(__('Trust current files / reset baseline', 'uviar-security-monitor'),'secondary','submit',false); echo '</form></div>';
        echo '<div class="uvsettings-tools" data-uv-tools="scans" hidden><h3>' . esc_html__('Manual check', 'uviar-security-monitor') . '</h3><form method="post" action="'.esc_url(admin_url('admin-post.php')).'"><input type="hidden" name="action" value="uviar_security_scan">';
        wp_nonce_field('uviar_security_scan'); submit_button(__('Scan now', 'uviar-security-monitor'),'secondary','submit',false); echo '</form></div>';
        echo '</div></div>';
        // UVIAR CSS is loaded through wp_enqueue_style().
        // UVIAR JavaScript is loaded through wp_enqueue_script().
        echo '</section><section class="uviar-security-panel" data-uv-panel="events" aria-label="' . esc_attr__('Event log', 'uviar-security-monitor') . '" hidden>';
        self::render_logbook($events);
        echo '</section></div>';
        // UVIAR JavaScript is loaded through wp_enqueue_script().
    }

    private static function fetch_messages() {
        if (get_option('uviar_messages_consent', 'no') !== 'yes') { return; }
        set_transient('uviar_messages_poll', 1, 15 * MINUTE_IN_SECONDS);
        $response = wp_safe_remote_get('https://uviar.net/wp-json/uviar/v1/messages/security', array('timeout'=>5, 'redirection'=>0, 'limit_response_size'=>1048576, 'user-agent'=>'UVIAR Security Messages', 'headers'=>array('Accept'=>'application/json')));
        $data = is_wp_error($response) || wp_remote_retrieve_response_code($response) !== 200 ? null : json_decode(wp_remote_retrieve_body($response), true);
        if (!is_array($data) || ($data['schema_version'] ?? null) !== 1 || !isset($data['messages']) || !is_array($data['messages']) || count($data['messages']) > 500) { update_option('uviar_messages_error', 'yes', false); return; }
        $items = array();
        foreach ($data['messages'] as $item) {
            if (!is_array($item) || !is_string($item['id'] ?? null) || !preg_match('/^[a-z0-9-]{1,80}$/D', $item['id'])) { update_option('uviar_messages_error', 'yes', false); return; }
            $clean = array('id'=>$item['id'], 'priority'=>in_array($item['priority'] ?? '', array('info','warning','critical'), true) ? $item['priority'] : 'info');
            foreach (array('nl','en') as $lang) {
                if (!is_string($item[$lang]['title'] ?? null) || !is_string($item[$lang]['body'] ?? null)) { update_option('uviar_messages_error', 'yes', false); return; }
                $clean[$lang] = array('title'=>sanitize_text_field($item[$lang]['title']), 'body'=>sanitize_textarea_field($item[$lang]['body']));
            }
            $clean['updated'] = is_string($item['updated'] ?? null) ? sanitize_text_field($item['updated']) : '';
            $items[$clean['id']] = $clean;
        }
        if (get_option('uviar_messages_consent', 'no') !== 'yes') { return; }
        update_option('uviar_messages_cache', $items, false);
        update_option('uviar_messages_error', 'no', false);
    }
    private static function messages_items() {
        return get_option('uviar_messages_consent', 'no') === 'yes' ? (array) get_option('uviar_messages_cache', array()) : array();
    }
    private static function messages_badge() {
        $read = (array) get_user_meta(get_current_user_id(), '_uviar_messages_read', true);
        $count = count(array_diff(array_keys(self::messages_items()), $read));
        return $count ? ' <span class="uvmessage-badge">' . esc_html((string) $count) . '</span>' : '';
    }
    public static function messages_action() {
        if (!current_user_can('manage_options')) { wp_die(esc_html__('Access denied.', 'uviar-security-monitor')); }
        check_admin_referer('uviar_messages_action');
        $action = isset($_POST['message_action']) && is_string($_POST['message_action']) ? sanitize_key(wp_unslash($_POST['message_action'])) : '';
        if ($action === 'enable') { update_option('uviar_messages_consent', 'yes', false); self::fetch_messages(); }
        elseif ($action === 'disable') { update_option('uviar_messages_consent', 'no', false); delete_option('uviar_messages_cache'); delete_option('uviar_messages_error'); delete_transient('uviar_messages_poll'); }
        elseif ($action === 'refresh' && get_option('uviar_messages_consent', 'no') === 'yes' && !get_transient('uviar_messages_manual')) { set_transient('uviar_messages_manual', 1, 30); self::fetch_messages(); }
        elseif ($action === 'read') { update_user_meta(get_current_user_id(), '_uviar_messages_read', array_keys(self::messages_items())); }
        $url = admin_url('admin.php?page=uviar-security&uvmessages=1');
        if ($action === 'open') {
            $id = isset($_POST['message_id']) && is_string($_POST['message_id']) ? sanitize_key(wp_unslash($_POST['message_id'])) : '';
            $items = self::messages_items();
            if (isset($items[$id])) {
                $read = (array) get_user_meta(get_current_user_id(), '_uviar_messages_read', true);
                $read = array_values(array_unique(array_merge($read, array($id))));
                update_user_meta(get_current_user_id(), '_uviar_messages_read', $read);
                $url = add_query_arg('uvmessage', $id, $url);
            }
        }
        wp_safe_redirect($url); exit;
    }
    private static function render_messages_page() {
        $enabled = get_option('uviar_messages_consent', 'no') === 'yes';
        echo '<section class="uviar-security-panel uvmessages" data-uv-panel="messages" hidden><div class="uvmessages-header uvmessage-shell"><div class="uvmessage-headline"><h2>' . esc_html__('Messages from UVIAR', 'uviar-security-monitor') . '</h2></div><div class="uvmessage-statusline"><span class="dashicons ' . esc_attr($enabled ? 'dashicons-yes-alt' : 'dashicons-info-outline') . '" aria-hidden="true"></span> ' . ($enabled ? esc_html__('Enabled', 'uviar-security-monitor') : esc_html__('Not connected yet', 'uviar-security-monitor')) . '</div>';
        if ($enabled) {
            echo '<details class="uvmessage-settings"><summary aria-label="' . esc_attr__('Connection settings', 'uviar-security-monitor') . '" title="' . esc_attr__('Connection settings', 'uviar-security-monitor') . '"><span class="dashicons dashicons-admin-generic" aria-hidden="true"></span></summary><div class="uvmessage-settings-content">';
        } else { echo '<div class="uvmessage-settings-content">'; }
        echo '<p>' . esc_html__('Optional connection to uviar.net over HTTPS. The server receives the request IP address and a generic user agent. No site URL, account details or scan results are sent. Messages are checked when an administrator opens this dashboard, at most once every 15 minutes automatically.', 'uviar-security-monitor') . '</p><p class="uvmessage-legal"><a href="' . esc_url('https://uviar.net/privacy.html') . '" target="_blank" rel="noopener noreferrer">' . esc_html__('Privacy policy', 'uviar-security-monitor') . '</a> · <a href="' . esc_url('https://uviar.net/privacy.html') . '" target="_blank" rel="noopener noreferrer">' . esc_html__('Service terms', 'uviar-security-monitor') . '</a></p><form method="post" action="' . esc_url(admin_url('admin-post.php')) . '"><input type="hidden" name="action" value="uviar_security_messages">';
        wp_nonce_field('uviar_messages_action');
        if (!$enabled) { echo '<button class="button button-primary" name="message_action" value="enable">' . esc_html__('Enable message connection', 'uviar-security-monitor') . '</button>'; }
        else { echo '<button class="button" name="message_action" value="disable">' . esc_html__('Disconnect', 'uviar-security-monitor') . '</button>'; }
        echo '</form></div>' . ($enabled ? '</details>' : '') . '</div>';
        if ($enabled && get_option('uviar_messages_error', 'no') === 'yes') { echo '<div class="uvmessage-card">' . esc_html__('Connection failed. Previously received messages may be outdated.', 'uviar-security-monitor') . '</div>'; }
        $items = self::messages_items();
        $read = (array) get_user_meta(get_current_user_id(), '_uviar_messages_read', true);
        $lang = strpos(get_user_locale(), 'nl') === 0 ? 'nl' : 'en';
        // This GET parameter only selects a message for display; changes to read status use a nonce-protected POST handler.
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only navigation, no state changes.
        $selected = isset($_GET['uvmessage']) && is_string($_GET['uvmessage']) ? sanitize_key(wp_unslash($_GET['uvmessage'])) : '';
        if (isset($items[$selected])) {
            $item = $items[$selected];
            echo '<a class="button uvmessage-back" href="' . esc_url(admin_url('admin.php?page=uviar-security&uvmessages=1')) . '">' . esc_html__('Back to messages', 'uviar-security-monitor') . '</a>';
            echo '<article class="uvmessage-card uvmessage-detail uvmessage-' . esc_attr($item['priority']) . '"><h3>' . esc_html($item[$lang]['title']) . '</h3><small>' . esc_html($item['updated']) . '</small><p>' . nl2br(esc_html($item[$lang]['body'])) . '</p></article>';
        } else {
            echo '<div class="uvmessage-toolbar"><h3>' . esc_html__('Inbox', 'uviar-security-monitor') . '</h3>';
            if ($enabled) {
                echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '"><input type="hidden" name="action" value="uviar_security_messages">';
                wp_nonce_field('uviar_messages_action');
                echo '<button class="uvmessage-iconbutton" name="message_action" value="refresh" aria-label="' . esc_attr__('Refresh messages', 'uviar-security-monitor') . '" title="' . esc_attr__('Refresh messages', 'uviar-security-monitor') . '"><span class="dashicons dashicons-update" aria-hidden="true"></span></button></form>';
            }
            echo '</div>';
            if (!$items) { echo '<div class="uvmessages-empty"><h3>' . esc_html__('No messages available', 'uviar-security-monitor') . '</h3></div>'; }
            foreach (array_reverse($items) as $item) {
                $type = $item['priority'];
                $label = $type === 'critical' ? __('Critical', 'uviar-security-monitor') : ($type === 'warning' ? __('Warning', 'uviar-security-monitor') : __('Info', 'uviar-security-monitor'));
                $unread = !in_array($item['id'], $read, true);
                echo '<form class="uvmessage-card uvmessage-row uvmessage-' . esc_attr($type) . '" method="post" action="' . esc_url(admin_url('admin-post.php')) . '"><input type="hidden" name="action" value="uviar_security_messages"><input type="hidden" name="message_id" value="' . esc_attr($item['id']) . '">';
                wp_nonce_field('uviar_messages_action');
                echo '<button type="submit" name="message_action" value="open" class="uvmessage-open' . esc_attr($unread ? ' is-unread' : '') . '"><span class="dashicons ' . esc_attr($unread ? 'dashicons-email-alt' : 'dashicons-email') . '" aria-hidden="true"></span><span class="uvmessage-title">' . esc_html($item[$lang]['title']) . '<small>' . esc_html($label . ' · ' . $item['updated']) . '</small></span>' . ($unread ? '<span class="uvmessage-badge">' . esc_html__('New', 'uviar-security-monitor') . '</span>' : '') . '<span class="dashicons dashicons-arrow-right-alt2" aria-hidden="true"></span></button></form>';
            }
            if ($enabled && $items) {
                echo '<form class="uvmessage-readall" method="post" action="' . esc_url(admin_url('admin-post.php')) . '"><input type="hidden" name="action" value="uviar_security_messages">';
                wp_nonce_field('uviar_messages_action');
                echo '<button name="message_action" value="read">' . esc_html__('Mark all as read', 'uviar-security-monitor') . '</button></form>';
            }
        }
        echo '</section>';
    }

    private static function render_help_page() {
        $sections = array(
            __('Getting started', 'uviar-security-monitor') => array(
                array(__('What does UVIAR Security do?', 'uviar-security-monitor'), __('The plugin records certain login attempts, user events, and changes to four selected WordPress core files. It detects and alerts, but does not block accounts or repair files.', 'uviar-security-monitor')),
                array(__('What does monitor active mean?', 'uviar-security-monitor'), __('The plugin is activated. This does not mean that every possible threat is detected or that every notification will be delivered.', 'uviar-security-monitor')),
                array(__('What is the security level?', 'uviar-security-monitor'), __('Default is a description, not a measured security score. There are currently no configurable scan profiles.', 'uviar-security-monitor')),
            ),
            __('Login security', 'uviar-security-monitor') => array(
                array(__('What is a failed login attempt?', 'uviar-security-monitor'), __('An attempt to log in where WordPress rejects the credentials that were entered.', 'uviar-security-monitor')),
                array(__('What is the alert threshold?', 'uviar-security-monitor'), __('The number of failed attempts required before a threshold alert can be triggered. Configurable from 2 to 30.', 'uviar-security-monitor')),
                array(__('What is the measurement window?', 'uviar-security-monitor'), __('The time window in which failed attempts are counted. For example, five attempts within five minutes. Configurable from 1 to 60 minutes.', 'uviar-security-monitor')),
                array(__('What is the alert cooldown?', 'uviar-security-monitor'), __('Example: you receive a login alert at 14:00. With a 60-minute cooldown, repeated alerts of the same type are temporarily limited. From 15:00, a new alert can be sent if the conditions are met. Login attempts are not blocked. Configurable from 5 to 1440 minutes.', 'uviar-security-monitor')),
                array(__('Does the plugin block suspicious visitors?', 'uviar-security-monitor'), __('No. The current version detects and alerts, but does not automatically block visitors.', 'uviar-security-monitor')),
            ),
            __('Users', 'uviar-security-monitor') => array(
                array(__('What is the administrator monitor?', 'uviar-security-monitor'), __('It records relevant changes involving users and administrators. It does not change user permissions itself.', 'uviar-security-monitor')),
                array(__('What if an unexpected administrator appears?', 'uviar-security-monitor'), __('Immediately check the WordPress user list and investigate who created the account. Change access permissions yourself if necessary.', 'uviar-security-monitor')),
            ),
            __('File integrity', 'uviar-security-monitor') => array(
                array(__('Which files are checked?', 'uviar-security-monitor'), __('wp-login.php, wp-settings.php, wp-load.php, and wp-includes/version.php. These are four selected WordPress core files.', 'uviar-security-monitor')),
                array(__('What is a file baseline?', 'uviar-security-monitor'), __('A previously stored reference state used to compare the current file contents. The initial baseline is not proof that the files are safe.', 'uviar-security-monitor')),
                array(__('What does a difference mean?', 'uviar-security-monitor'), __('A selected file has changed or is unavailable. This can also be caused by a legitimate update. Investigate the cause first.', 'uviar-security-monitor')),
                array(__('When may I reset the baseline?', 'uviar-security-monitor'), __('Only after you have reviewed and trust the current files. Otherwise, you could record an unwanted change as normal.', 'uviar-security-monitor')),
                array(__('Is this a full malware scan?', 'uviar-security-monitor'), __('No. The check is limited to four selected core files and can miss other malicious files.', 'uviar-security-monitor')),
            ),
            __('Scans and absence checks', 'uviar-security-monitor') => array(
                array(__('What is a manual scan?', 'uviar-security-monitor'), __('A check that you start yourself using the Scan now button.', 'uviar-security-monitor')),
                array(__('What is WP-Cron?', 'uviar-security-monitor'), __('The WordPress task scheduling system. Scheduled tasks are usually triggered by website traffic, so execution may occur later than planned.', 'uviar-security-monitor')),
                array(__('What is the automatic file check?', 'uviar-security-monitor'), __('A scheduled daily check of the selected core files through WP-Cron.', 'uviar-security-monitor')),
                array(__('What is an absence check?', 'uviar-security-monitor'), __('A check of selected files around a period when an administrator is logged out. If scheduling the check fails, you should not rely on that check.', 'uviar-security-monitor')),
            ),
            __('Notifications', 'uviar-security-monitor') => array(
                array(__('When will I receive an email?', 'uviar-security-monitor'), __('When email alerts are enabled and a supported event meets the notification conditions. Delivery is not guaranteed.', 'uviar-security-monitor')),
                array(__('Why am I not receiving an email?', 'uviar-security-monitor'), __('Check whether email alerts are enabled, the notification address is correct, and the message is not in spam. Use Send test email.', 'uviar-security-monitor')),
                array(__('What does the test email do?', 'uviar-security-monitor'), __('It tests whether WordPress can submit a test message to the mail server. It does not prove that every future alert will be delivered.', 'uviar-security-monitor')),
            ),
            __('Event log', 'uviar-security-monitor') => array(
                array(__('What do the severity levels mean?', 'uviar-security-monitor'), __('Information describes a recorded event. Warning requires additional attention, but does not by itself prove an attack.', 'uviar-security-monitor')),
                array(__('How do I search and filter?', 'uviar-security-monitor'), __('Use the search field and filters for severity, event type, and date. Select Apply to filter; Clear resets the filters.', 'uviar-security-monitor')),
                array(__('How do I view details?', 'uviar-security-monitor'), __('Select an event or View to read the recorded explanation and advice.', 'uviar-security-monitor')),
                array(__('What do 30 days and 150 events mean?', 'uviar-security-monitor'), __('The current event log limits are a maximum of 30 days and a maximum of 150 events. Older records may be removed automatically. Export anything you want to keep in time.', 'uviar-security-monitor')),
            ),
            __('Performance and advanced settings', 'uviar-security-monitor') => array(
                array(__('How much server load does the plugin cause?', 'uviar-security-monitor'), __('No reliable measurement is available yet. The plugin limits the event log and checks a small selection of files.', 'uviar-security-monitor')),
                array(__('What does trust current files mean?', 'uviar-security-monitor'), __('Example: after a legitimate WordPress update, a checked file may be different. First investigate whether the change really came from the update. Only then should you save the current files as the new baseline. If in doubt, do not do this.', 'uviar-security-monitor')),
                array(__('What should I do about a suspicious change?', 'uviar-security-monitor'), __('Check recent updates, review the affected files through a trusted administration method, and create a backup if necessary. Do not trust the new baseline until the cause is clear.', 'uviar-security-monitor')),
            ),
        );
        echo '<section class="uviar-security-panel uvhelp" data-uv-panel="help" aria-label="' . esc_attr__('Help', 'uviar-security-monitor') . '" hidden><div class="uviar-security-section"><h2>' . esc_html__('📖 Help &amp; guidance', 'uviar-security-monitor') . '</h2><p>' . esc_html__('Guidance for UVIAR Security features. This plugin detects and alerts; it does not guarantee complete security.', 'uviar-security-monitor') . '</p><label for="uvhelp-search"><strong>' . esc_html__('Search help', 'uviar-security-monitor') . '</strong></label><input type="search" id="uvhelp-search" placeholder="' . esc_attr__('For example: cooldown, WP-Cron...', 'uviar-security-monitor') . '" aria-label="' . esc_attr__('Search help', 'uviar-security-monitor') . '"><p id="uvhelp-empty" hidden>' . esc_html__('No help found. Try another search term.', 'uviar-security-monitor') . '</p>';
        foreach ($sections as $title => $items) {
            echo '<div class="uvhelp-group"><h3>'.esc_html($title).'</h3>';
            foreach ($items as $item) {
                echo '<details class="uvhelp-entry"><summary>'.esc_html($item[0]).'</summary><p>'.esc_html($item[1]).'</p></details>';
            }
            echo '</div>';
        }
        echo '<p class="uvhelp-foot">' . esc_html__('Need more help? Check the event log first, then use the test email or run a manual scan. An alert is not proof of a hack.', 'uviar-security-monitor') . '</p></div>';
        // UVIAR CSS is loaded through wp_enqueue_style().
        echo '</section>';
    }

    private static function render_scan_page($events) {
        $files = self::core_files();
        $scan_events = array_values(array_filter($events, function($event) { return ($event['type'] ?? '') === 'scan' || ($event['type'] ?? '') === 'file'; }));
        echo '<section class="uviar-security-panel" data-uv-panel="scans" aria-label="Scans" hidden><div class="uvscan">';
        echo '<header class="uvscan-head"><div><h2>' . esc_html__('◉ Scans', 'uviar-security-monitor') . '</h2><p>' . esc_html__('Check changes to selected WordPress core files.', 'uviar-security-monitor') . '</p></div><span class="uvscan-badge">' . esc_html__('File monitor · 4 core files', 'uviar-security-monitor') . '</span></header>';
        $last_result = get_option(self::LAST_SCAN, array());
        if (is_array($last_result) && !empty($last_result['time'])) {
            echo '<p><strong>' . esc_html__('Last scan:', 'uviar-security-monitor') . '</strong> '.esc_html($last_result['time']).' · '.esc_html((string)($last_result['checked'] ?? 0)).' ' . esc_html__('files', 'uviar-security-monitor') . ' · '.esc_html((string)($last_result['differences'] ?? 0)).' ' . esc_html__('differences', 'uviar-security-monitor') . '. '.(($last_result['status'] ?? '') === 'reference_created' ? esc_html__('Baseline created; no comparison yet.', 'uviar-security-monitor') : '').'</p>';
        }
        $absence_state = get_user_meta(get_current_user_id(), self::ABSENCE_STATUS, true);
        if (is_array($absence_state)) {
            $absence_label = (string) ($absence_state['state'] ?? 'onbekend');
            $absence_detail = (string) ($absence_state['detail'] ?? '');
            $absence_count = isset($absence_state['differences']) ? absint($absence_state['differences']) : null;
            // Older versions only saved a textual count; support existing installations.
            if (null === $absence_count && preg_match('/^(\d+) afwijking/', $absence_detail, $matches)) {
                $absence_count = absint($matches[1]);
            }
            echo '<p><strong>' . esc_html__('Last absence check (historical result):', 'uviar-security-monitor') . '</strong> ' . esc_html($absence_label . ' · ' . $absence_detail) . '</p>';
            $last_scan_time = is_array($last_result) ? strtotime((string) ($last_result['time'] ?? '')) : false;
            $absence_time = absint($absence_state['time'] ?? 0);
            if ('completed' === $absence_label && $absence_count > 0 && $last_scan_time && $last_scan_time >= $absence_time && isset($last_result['differences']) && 0 === (int) $last_result['differences'] && 'completed' === ($last_result['status'] ?? '')) {
                echo '<p><strong>' . esc_html__('Current assessment:', 'uviar-security-monitor') . '</strong> ' . esc_html__('The later file integrity scan found 0 differences compared with the stored baseline. The earlier absence alert remains in the history; this does not automatically explain the original change.', 'uviar-security-monitor') . '</p>';
            } elseif ('completed' === $absence_label && $absence_count > 0) {
                echo '<p><strong>' . esc_html__('Current assessment:', 'uviar-security-monitor') . '</strong> ' . esc_html__('This is an earlier detection, not proof that the difference is still present. Run a new file integrity scan and assess the cause.', 'uviar-security-monitor') . '</p>';
            }
        } else {
            echo '<p><strong>' . esc_html__('Absence check:', 'uviar-security-monitor') . '</strong> ' . esc_html__('No previous check recorded; first log out explicitly through WordPress.', 'uviar-security-monitor') . '</p>';
        }
        echo '<div class="uvscan-grid"><div class="uvscan-choice"><span class="uvscan-symbol">▣</span><h3>' . esc_html__('Quick file integrity scan', 'uviar-security-monitor') . '</h3><p>' . esc_html__('Compares the current contents of four important WordPress files with the previously stored baseline.', 'uviar-security-monitor') . '</p><span class="uvscan-label">' . esc_html__('Available', 'uviar-security-monitor') . '</span></div>';
        echo '<div class="uvscan-choice uvscan-disabled"><span class="uvscan-symbol">▤</span><h3>' . esc_html__('Full scan', 'uviar-security-monitor') . '</h3><p>' . esc_html__('A scan of all WordPress, plugin, and theme files is not yet available.', 'uviar-security-monitor') . '</p><span class="uvscan-label">' . esc_html__('Not yet available', 'uviar-security-monitor') . '</span></div>';
        echo '<div class="uvscan-choice uvscan-disabled"><span class="uvscan-symbol">◈</span><h3>' . esc_html__('Plugin and theme scan', 'uviar-security-monitor') . '</h3><p>' . esc_html__('Targeted scanning of plugins and themes is not yet implemented.', 'uviar-security-monitor') . '</p><span class="uvscan-label">' . esc_html__('Not yet available', 'uviar-security-monitor') . '</span></div></div>';
        echo '<div class="uvscan-actions"><form method="post" action="'.esc_url(admin_url('admin-post.php')).'"><input type="hidden" name="action" value="uviar_security_scan">';
        wp_nonce_field('uviar_security_scan');
        echo '<button class="uvscan-primary" type="submit">' . esc_html__('▷ Run file integrity scan now', 'uviar-security-monitor') . '</button></form>';
        echo '<form method="post" action="'.esc_url(admin_url('admin-post.php')).'" onsubmit="return confirm(\'' . esc_js(__('Only continue if you have checked the files. Save a new baseline?', 'uviar-security-monitor')) . '\');"><input type="hidden" name="action" value="uviar_security_reset">';
        wp_nonce_field('uviar_security_reset');
        echo '<button class="uvscan-secondary" type="submit">' . esc_html__('↻ Reset file baseline', 'uviar-security-monitor') . '</button></form></div>';
        echo '<div class="uvscan-bottom"><article class="uvscan-panel"><h3>' . esc_html__('Checked files', 'uviar-security-monitor') . '</h3><p>' . esc_html__('The daily check runs through WP-Cron. The exact time may vary.', 'uviar-security-monitor') . '</p><ul>';
        foreach ($files as $file) { echo '<li><span>✓</span> <code>'.esc_html($file).'</code></li>'; }
        echo '</ul><p class="uvscan-caution">' . esc_html__('This check only detects differences from the baseline. No difference does not mean that the website is completely secure.', 'uviar-security-monitor') . '</p></article>';
        echo '<article class="uvscan-panel"><h3>' . esc_html__('Recent scan and file events', 'uviar-security-monitor') . '</h3>';
        if (!$scan_events) { echo '<p>' . esc_html__('No scan events have been recorded yet.', 'uviar-security-monitor') . '</p>'; }
        else { echo '<div class="uvscan-history">'; foreach (array_slice($scan_events,0,6) as $event) { echo '<div class="uvscan-event"><strong>'.esc_html(self::event_time($event)).'</strong><span>'.esc_html(self::display_message($event)).'</span></div>'; } echo '</div>'; }
        echo '<p>' . esc_html__('Details and filters are available in the Event log tab.', 'uviar-security-monitor') . '</p></article></div>';
        echo '<p class="uvscan-caution">' . esc_html__('UVIAR Security detects and alerts. The plugin does not repair, block, or modify website files. New check values are stored only when the baseline is manually reset.', 'uviar-security-monitor') . '</p></div>';
        echo '</section>';
    }
    private static function event_level($event) {
        $type = $event['type'] ?? '';
        $message = strtolower((string) ($event['message'] ?? ''));
        $code = sanitize_key((string) ($event['code'] ?? ''));
        if ($type === 'file' && ('file_difference_resolved' === $code || strpos($message, 'eerdere afwijking opgelost') !== false)) { return 'info'; }
        if ($type === 'file' && ('file_difference' === $code || strpos($message, 'gewijzigd') !== false || strpos($message, 'changed') !== false || strpos($message, 'onbekend') !== false)) { return 'critical'; }
        if ($code === 'login_behavior') { return array('high'=>'critical','warning'=>'warning','info'=>'info')[$event['args']['risk'] ?? ''] ?? 'warning'; }
        if ($code === 'login_success_after_failures') { return 'critical'; }
        if (in_array($type, array('login','admin','file'), true)) { return 'warning'; }
        return 'info';
    }
    private static function event_title($event) {
        $type = $event['type'] ?? '';
        return array('login'=>__('Login activity', 'uviar-security-monitor'),'admin'=>__('Administrator change', 'uviar-security-monitor'),'file'=>__('File integrity', 'uviar-security-monitor'),'scan'=>__('Scan completed', 'uviar-security-monitor'),'update'=>__('Update recorded', 'uviar-security-monitor'),'test'=>__('Test notification', 'uviar-security-monitor'))[$type] ?? __('Event', 'uviar-security-monitor');
    }
    private static function event_advice($event) {
        switch ($event['type'] ?? '') {
            case 'file': return __('Check whether there was a recent legitimate update or file change. If in doubt, compare it with a trusted original version. A change does not automatically mean an attack.', 'uviar-security-monitor');
            case 'login': return __('Check whether the attempts were expected. Use strong, unique passwords and two-factor authentication.', 'uviar-security-monitor');
            case 'admin': return __('Check in WordPress > Users whether you authorized this change.', 'uviar-security-monitor');
            case 'update': return __('Check whether the update was expected. A recorded update does not prove that files are safe.', 'uviar-security-monitor');
            default: return __('This is a recorded event. Review the details and decide whether further investigation is needed.', 'uviar-security-monitor');
        }
    }
    private static function render_logbook($events) {
        $counts = array('critical'=>0,'warning'=>0,'info'=>0);
        foreach ($events as $event) { $counts[self::event_level($event)]++; }
        // Server-side fallback: filters work even when dashboard JavaScript fails.
        // phpcs:disable WordPress.Security.NonceVerification.Recommended -- GET values only filter and render log entries; no mutations.
        $uv_q = isset($_GET['uvlog_q']) ? sanitize_text_field(wp_unslash($_GET['uvlog_q'])) : '';
        $uv_level = isset($_GET['uvlog_level']) ? sanitize_key(wp_unslash($_GET['uvlog_level'])) : '';
        $uv_type = isset($_GET['uvlog_type']) ? sanitize_key(wp_unslash($_GET['uvlog_type'])) : '';
        $uv_days = isset($_GET['uvlog_days']) ? absint($_GET['uvlog_days']) : 0;
        if (!in_array($uv_level, array('', 'critical', 'warning', 'info'), true)) $uv_level = '';
        if (!in_array($uv_type, array('', 'login', 'admin', 'file', 'scan', 'update', 'test'), true)) $uv_type = '';
        if (!in_array($uv_days, array(0, 1, 7, 30), true)) $uv_days = 0;
        $uv_all_events = $events;
        $events = array_values(array_filter($events, static function($e) use ($uv_q, $uv_level, $uv_type, $uv_days) {
            if ($uv_level && self::event_level($e) !== $uv_level) return false;
            if ($uv_type && ($e['type'] ?? '') !== $uv_type) return false;
            if ($uv_q && stripos(self::event_title($e).' '.self::display_message($e).' '.($e['time'] ?? ''), $uv_q) === false) return false;
            if ($uv_days) {
                try { $stamp = (new DateTimeImmutable((string)($e['time'] ?? ''), wp_timezone()))->getTimestamp(); }
                catch (Exception $ex) { return false; }
                if ($stamp < time() - $uv_days * DAY_IN_SECONDS) return false;
            }
            return true;
        }));
        echo '<div class="uvlog"><div class="uvlog-heading"><div><h2>' . esc_html__('▤ Event log', 'uviar-security-monitor') . '</h2><p>' . esc_html__('Overview of recorded security events on your website.', 'uviar-security-monitor') . '</p></div>';
        echo '<button type="button" class="uvlog-btn" id="uvlog-export">' . esc_html__('↓ Export (CSV)', 'uviar-security-monitor') . '</button></div>';
        echo '<div class="uvlog-stats">';
        foreach (array('critical'=>__('Critical', 'uviar-security-monitor'),'warning'=>__('Warnings', 'uviar-security-monitor'),'info'=>__('Information', 'uviar-security-monitor')) as $key=>$label) {
            echo '<div class="uvlog-stat uvlog-'.esc_attr($key).'"><span>'.esc_html($label).'</span><strong>'.esc_html((string)$counts[$key]).'</strong></div>';
        }
        echo '<div class="uvlog-stat"><span>' . esc_html__('Total', 'uviar-security-monitor') . '</span><strong>'.esc_html((string)count($events)).'</strong></div></div>';
        echo '<div class="uvlog-layout"><div class="uvlog-main"><form class="uvlog-filters" method="get" action="'.esc_url(admin_url('admin.php')).'">';
        echo '<input type="hidden" name="page" value="'.esc_attr(isset($_GET['page']) ? sanitize_key(wp_unslash($_GET['page'])) : 'uviar-security').'">';
        echo '<input type="hidden" name="uvlog_active" value="1">';
        echo '<input type="search" name="uvlog_q" id="uvlog-search" value="'.esc_attr($uv_q).'" placeholder="' . esc_attr__('Search event log...', 'uviar-security-monitor') . '" aria-label="' . esc_attr__('Search event log', 'uviar-security-monitor') . '">';
        echo '<select name="uvlog_level" id="uvlog-level" aria-label="' . esc_attr__('Filter severity', 'uviar-security-monitor') . '">';
        foreach (array(''=>__('All severity levels', 'uviar-security-monitor'),'critical'=>__('Critical', 'uviar-security-monitor'),'warning'=>__('Warning', 'uviar-security-monitor'),'info'=>__('Information', 'uviar-security-monitor')) as $k=>$v) echo '<option value="'.esc_attr($k).'" '.selected($uv_level,$k,false).'>'.esc_html($v).'</option>';
        echo '</select><select name="uvlog_type" id="uvlog-type" aria-label="' . esc_attr__('Filter event', 'uviar-security-monitor') . '">';
        foreach (array(''=>__('All events', 'uviar-security-monitor'),'login'=>__('Login attempts', 'uviar-security-monitor'),'admin'=>__('Administrators', 'uviar-security-monitor'),'file'=>__('Files', 'uviar-security-monitor'),'scan'=>'Scans','update'=>'Updates','test'=>__('Test notifications', 'uviar-security-monitor')) as $k=>$v) echo '<option value="'.esc_attr($k).'" '.selected($uv_type,$k,false).'>'.esc_html($v).'</option>';
        echo '</select><select name="uvlog_days" id="uvlog-date" aria-label="' . esc_attr__('Filter period', 'uviar-security-monitor') . '">';
        foreach (array(0=>__('All dates', 'uviar-security-monitor'),1=>__('Last 24 hours', 'uviar-security-monitor'),7=>__('Last 7 days', 'uviar-security-monitor'),30=>__('Last 30 days', 'uviar-security-monitor')) as $k=>$v) echo '<option value="'.esc_attr((string)$k).'" '.selected($uv_days,$k,false).'>'.esc_html($v).'</option>';
        echo '</select><button type="submit" class="uvlog-btn">' . esc_html__('Apply', 'uviar-security-monitor') . '</button><a class="uvlog-btn" id="uvlog-reset" href="'.esc_url(add_query_arg(array('page'=>isset($_GET['page']) ? sanitize_key(wp_unslash($_GET['page'])) : 'uviar-security','uvlog_active'=>1), admin_url('admin.php'))).'" aria-label="' . esc_attr__('Clear filters', 'uviar-security-monitor') . '">↻ ' . esc_html__('Clear', 'uviar-security-monitor') . '</a></form>';
        // phpcs:enable WordPress.Security.NonceVerification.Recommended
        echo '<div class="uvlog-tablewrap"><table class="uvlog-table"><thead><tr><th>' . esc_html__('Date & time', 'uviar-security-monitor') . '</th><th>' . esc_html__('Level', 'uviar-security-monitor') . '</th><th>' . esc_html__('Event', 'uviar-security-monitor') . '</th><th>' . esc_html__('Details', 'uviar-security-monitor') . '</th><th>' . esc_html__('Action', 'uviar-security-monitor') . '</th></tr></thead><tbody id="uvlog-rows">';
        foreach ($events as $i=>$event) {
            $level=self::event_level($event);
            $title=self::event_title($event);
            $message=self::display_message($event);
            $time=self::event_time($event);
            $timestamp=0;
            try { $timestamp=isset($event['utc']) ? absint($event['utc']) : (new DateTimeImmutable($time, wp_timezone()))->getTimestamp(); } catch (Exception $e) {}
            echo '<tr tabindex="0" role="button" aria-label="' . esc_attr__('View event details', 'uviar-security-monitor') . '" data-uv-index="'.esc_attr((string)$i).'" data-uv-level="'.esc_attr($level).'" data-uv-type="'.esc_attr((string)($event['type'] ?? '')).'" data-uv-time="'.esc_attr((string)$timestamp).'">';
            echo '<td><time><span>'.esc_html(substr($time, 0, 10)).'</span> <span>'.esc_html(substr($time, 11)).'</span></time></td><td><span class="uvlog-pill uvlog-'.esc_attr($level).'">'.esc_html(array('critical'=>__('Critical', 'uviar-security-monitor'),'warning'=>__('Warning', 'uviar-security-monitor'),'info'=>__('Information', 'uviar-security-monitor'))[$level]).'</span></td>';
            echo '<td><a class="uvlog-detail-link" href="#uvlog-detail-'.esc_attr((string)$i).'">'.esc_html($title).'</a></td><td class="uvlog-detailtext">'.esc_html($message).'</td>';
            echo '<td><a class="uvlog-btn uvlog-detail-link" href="#uvlog-detail-'.esc_attr((string)$i).'">◉ ' . esc_html__('View', 'uviar-security-monitor') . '</a></td></tr>';
        }
        echo '</tbody></table><p class="uvlog-empty" id="uvlog-empty" hidden>' . esc_html__('No events found.', 'uviar-security-monitor') . '</p></div>';
        echo '<div class="uvlog-bottom"><span id="uvlog-count"></span><div><button type="button" class="uvlog-btn" id="uvlog-prev">‹ ' . esc_html__('Previous', 'uviar-security-monitor') . '</button> <span id="uvlog-page"></span> <button type="button" class="uvlog-btn" id="uvlog-next">' . esc_html__('Next', 'uviar-security-monitor') . ' ›</button></div></div>';
        echo '<p class="uvlog-footnote">' . esc_html__('A maximum of 150 events are retained for up to 30 days. Severity levels are indicators, not confirmation of an attack. IP addresses, passwords, and raw login names are not stored.', 'uviar-security-monitor') . '</p>';
        echo '<form method="post" action="'.esc_url(admin_url('admin-post.php')).'" onsubmit="return confirm(\'' . esc_js(__('Permanently delete all event log data?', 'uviar-security-monitor')) . '\');"><input type="hidden" name="action" value="uviar_security_clear_log">';
        wp_nonce_field('uviar_security_clear_log'); echo '<input type="submit" class="button uviar-danger" value="' . esc_attr__('Clear event log', 'uviar-security-monitor') . '"></form></div>';
        echo '<aside class="uvlog-aside" id="uvlog-aside"><div class="uvlog-asidehead"><h3>' . esc_html__('Event details', 'uviar-security-monitor') . '</h3><a class="uvlog-btn" href="#uvlog-aside" aria-label="' . esc_attr__('Close details', 'uviar-security-monitor') . '">×</a></div><div id="uvlog-selected">' . esc_html__('Select an event to view details and advice.', 'uviar-security-monitor') . '</div>';
        foreach ($events as $i=>$event) {
            echo '<section class="uvlog-server-detail" id="uvlog-detail-'.esc_attr((string)$i).'">';
            echo '<h4>'.esc_html(self::event_title($event)).'</h4>';
            echo '<p><strong>' . esc_html__('Date:', 'uviar-security-monitor') . '</strong> '.esc_html(self::event_time($event)).'</p>';
            echo '<p><strong>' . esc_html__('Details:', 'uviar-security-monitor') . '</strong> '.esc_html(self::display_message($event)).'</p>';
            echo '<p><strong>' . esc_html__('Advice:', 'uviar-security-monitor') . '</strong> '.esc_html(self::event_advice($event)).'</p>';
            echo '</section>';
        }
        echo '</aside></div></div>';
        $data=array();
        foreach ($events as $event) {
            $data[]=array('time'=>self::event_time($event),'level'=>self::event_level($event),'type'=>self::event_title($event),'message'=>self::display_message($event),'advice'=>self::event_advice($event));
        }
        wp_add_inline_script('uviar-security-admin', 'window.uviarSecurityLogData = ' . wp_json_encode($data, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) . ';', 'before');
        // UVIAR CSS is loaded through wp_enqueue_style().
        // UVIAR JavaScript is loaded through wp_enqueue_script().
    }

    private static function render_overview($events, $alerts_enabled, $last_alert, $today_count) {
        $counts = array('critical'=>0,'warning'=>0,'info'=>0);
        foreach ($events as $event) { $level=self::event_level($event); if (isset($counts[$level])) { $counts[$level]++; } }
        $theme=wp_get_theme();
        $plugins=get_option('active_plugins', array());
        $last_scan=null;
        foreach ($events as $event) { if (($event['type']??'')==='scan') { $last_scan=$event; break; } }
        echo '<section class="uviar-security-panel" data-uv-panel="overview" aria-label="' . esc_attr__('Overview', 'uviar-security-monitor') . '"><div class="uvoverview">';
        echo '<div class="uvo-top"><div class="uvo-status"><span class="uvo-shield">♢</span><div><h2>' . esc_html__('Security monitor active', 'uviar-security-monitor') . '</h2><p>'.($counts['critical'] ? sprintf( /* translators: %s: critical event count. */ esc_html__('%s potentially critical events are present in the retained log.', 'uviar-security-monitor'), esc_html((string) $counts['critical'])) : esc_html__('No critical events in the retained log.', 'uviar-security-monitor')).'</p><small>' . esc_html__('This does not guarantee website security. The plugin checks selected components only.', 'uviar-security-monitor') . '</small></div></div>';
        foreach (array('critical'=>__('Critical', 'uviar-security-monitor'),'warning'=>__('Warnings', 'uviar-security-monitor'),'info'=>__('Information', 'uviar-security-monitor')) as $key=>$label) { echo '<div class="uvo-counter uvo-'.esc_attr($key).'"><span>'.esc_html($label).'</span><strong>'.esc_html((string)$counts[$key]).'</strong></div>'; }
        echo '<div class="uvo-counter"><span>' . esc_html__('Total', 'uviar-security-monitor') . '</span><strong>'.esc_html((string)count($events)).'</strong></div></div>';
        echo '<div class="uvo-grid"><div class="uvo-card"><h3>' . esc_html__('◉ Website information', 'uviar-security-monitor') . '</h3><dl>';
        foreach (array('WordPress'=>get_bloginfo('version'),__('Active theme', 'uviar-security-monitor')=>$theme->get('Name').' ('.$theme->get('Version').')',__('Active plugins', 'uviar-security-monitor')=>(string)count($plugins),__('PHP version', 'uviar-security-monitor')=>PHP_VERSION) as $label=>$value) { echo '<div><dt>'.esc_html($label).'</dt><dd>'.esc_html($value).'</dd></div>'; }
        echo '</dl></div><div class="uvo-card"><h3>' . esc_html__('◎ Last recorded scan', 'uviar-security-monitor') . '</h3>';
        if ($last_scan) { echo '<p><strong>'.esc_html((string)($last_scan['time']??'')).'</strong></p><p>'.esc_html(self::display_message($last_scan)).'</p>'; } else { echo '<p>' . esc_html__('No scan event has been recorded yet.', 'uviar-security-monitor') . '</p>'; }
        echo '<p class="uvo-muted">' . esc_html__('A scan event does not mean that all files were checked.', 'uviar-security-monitor') . '</p><button type="button" class="uvo-action" data-uvo-open="scans">' . esc_html__('View scans', 'uviar-security-monitor') . '</button></div>';
        echo '<div class="uvo-card"><h3>' . esc_html__('⌁ Recent activity', 'uviar-security-monitor') . '</h3>';
        if (!$events) { echo '<p>' . esc_html__('No events have been recorded yet.', 'uviar-security-monitor') . '</p>'; }
        foreach (array_slice($events,0,5) as $event) { echo '<div class="uvo-event"><span>'.esc_html(self::event_title($event)).'<small>'.esc_html(self::display_message($event)).'</small></span><time>'.esc_html(self::event_time($event)).'</time></div>'; }
        echo '<button type="button" class="uvo-action" data-uvo-open="events">' . esc_html__('View full event log', 'uviar-security-monitor') . '</button></div></div>';
        echo '<div class="uvo-grid uvo-bottom"><div class="uvo-card"><h3>' . esc_html__('♧ Security features', 'uviar-security-monitor') . '</h3><dl>';
        foreach (array(
            array(__('Login monitor', 'uviar-security-monitor'), __('Records failed login attempts', 'uviar-security-monitor'), true),
            array(__('User monitor', 'uviar-security-monitor'), __('Records changes to user permissions', 'uviar-security-monitor'), true),
            array(__('File integrity', 'uviar-security-monitor'), __('Checks selected core files', 'uviar-security-monitor'), true),
            array(__('Email alerts', 'uviar-security-monitor'), __('Delivery through WordPress', 'uviar-security-monitor'), $alerts_enabled),
        ) as $feature) { echo '<div><dt><strong>'.esc_html($feature[0]).'</strong><small>'.esc_html($feature[1]).'</small></dt><dd>'.esc_html($feature[2] ? __('On', 'uviar-security-monitor') : __('Off', 'uviar-security-monitor')).'</dd></div>'; }
        echo '</dl><p class="uvo-muted">' . esc_html__('Features report events and do not automatically block or repair anything.', 'uviar-security-monitor') . '</p></div>';
        echo '<div class="uvo-card"><h3>' . esc_html__('⚡ Quick actions', 'uviar-security-monitor') . '</h3><div class="uvo-actions"><button type="button" class="uvo-action uvo-gold" data-uvo-open="scans">' . esc_html__('Go to file integrity scan', 'uviar-security-monitor') . '</button><button type="button" class="uvo-action" data-uvo-open="events">' . esc_html__('View event log', 'uviar-security-monitor') . '</button><button type="button" class="uvo-action" data-uvo-open="settings">' . esc_html__('Open settings', 'uviar-security-monitor') . '</button></div><p class="uvo-muted">' . esc_html__('The file integrity scan starts on the Scans page after your confirmation.', 'uviar-security-monitor') . '</p></div></div></div></section>';
        // UVIAR CSS is loaded through wp_enqueue_style().
        // UVIAR JavaScript is loaded through wp_enqueue_script().
    }

}
