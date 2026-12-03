#ifndef USB_HELPERS_H
#define USB_HELPERS_H

#include <stdint.h>
#include <libusb.h>

/*
 * Perform a USB control transfer with a data stage.
 * Returns number of bytes transferred on success, negative libusb error code
 * on failure.
 */
int usb_ctrl_transfer(libusb_device_handle *dev,
                      uint8_t bmRequestType,
                      uint8_t bRequest,
                      uint16_t wValue,
                      uint16_t wIndex,
                      unsigned char *data,
                      uint16_t wLength,
                      unsigned int timeout);

/*
 * Perform a USB control transfer with no data stage (wLength=0).
 * Returns 0 on success, negative libusb error code on failure.
 */
int usb_ctrl_transfer_no_data(libusb_device_handle *dev,
                              uint8_t bmRequestType,
                              uint8_t bRequest,
                              uint16_t wValue,
                              uint16_t wIndex,
                              unsigned int timeout);

/*
 * Print a human-readable description of a libusb error code to stderr.
 */
void usb_print_error(int libusb_error);

/*
 * usb_ctrl_transfer_async -- Like usb_ctrl_transfer but treats TIMEOUT
 * and PIPE as non-fatal: returns 0 on those so callers can treat them as
 * "transfer accepted but short".  Returns -1 on any other error.
 *
 * Used by the checkm8 heap-spray stage to send stall-probing requests
 * without aborting the spray loop on expected device stalls.
 */
int usb_ctrl_transfer_async(libusb_device_handle *dev,
                            uint8_t bmRequestType,
                            uint8_t bRequest,
                            uint16_t wValue,
                            uint16_t wIndex,
                            unsigned char *data,
                            uint16_t wLength,
                            unsigned int timeout_ms);

/*
 * usb_ctrl_transfer_async_ret -- Same as usb_ctrl_transfer_async but
 * returns the actual byte count (0 on TIMEOUT/PIPE, negative on hard
 * failure).  Used where the caller needs to know how many bytes were
 * received before the abort.
 */
int usb_ctrl_transfer_async_ret(libusb_device_handle *dev,
                                uint8_t bmRequestType,
                                uint8_t bRequest,
                                uint16_t wValue,
                                uint16_t wIndex,
                                unsigned char *data,
                                uint16_t wLength,
                                unsigned int timeout_ms);

#endif /* USB_HELPERS_H */
