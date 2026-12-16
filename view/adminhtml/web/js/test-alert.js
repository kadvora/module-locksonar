define(['jquery'], function ($) {
    'use strict';

    return function (config) {
        var $button = $('#' + config.buttonId);
        var $status = $('#' + config.statusId);

        if (!$button.length) {
            return;
        }

        $button.on('click', function () {
            $button.prop('disabled', true);
            $status
                .removeClass('is-success is-error')
                .addClass('is-pending')
                .text('Sending test alert...');

            $.ajax({
                url: config.url,
                type: 'POST',
                dataType: 'json',
                data: {
                    form_key: window.FORM_KEY || '',
                    channel: config.channel || ''
                }
            }).done(function (response) {
                var ok = Boolean(response && response.success);
                var message = (response && response.message)
                    ? response.message
                    : (ok ? 'Test alert delivered.' : 'Test alert failed.');
                if (response && response.http_status) {
                    message += ' (HTTP ' + response.http_status + ')';
                }

                $status
                    .removeClass('is-pending is-success is-error')
                    .addClass(ok ? 'is-success' : 'is-error')
                    .text(message);
            }).fail(function (jqXHR) {
                var msg = 'Test alert request failed (HTTP ' + (jqXHR.status || 'error') + ').';
                if (jqXHR.responseJSON && jqXHR.responseJSON.message) {
                    msg = jqXHR.responseJSON.message;
                }
                $status
                    .removeClass('is-pending is-success')
                    .addClass('is-error')
                    .text(msg);
            }).always(function () {
                $button.prop('disabled', false);
            });
        });
    };
});
