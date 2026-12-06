#!/bin/sh
# P4 run 6 follow-up: is it the bind, or the device?
( echo hi > /tmp/rwtest ); echo "rwbind_regular=$?"
( echo x > /tmp/null2 ); echo "bind_dev_null=$?"
( echo x > /dev/null ); echo "cfg_dev_null=$?"
ls -l /tmp/rwtest /tmp/null2 /dev/null 2>&1
