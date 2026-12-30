for k in /boot-k/vmlinuz-*; do
  echo "################ $k"
  cp /disk.img /tmp/d.img
  timeout 260 qemu-system-x86_64 -M q35 -cpu max -m 1024 -smp 2 -nographic -no-reboot -nic none \
    -kernel $k -drive file=/tmp/d.img,format=raw,if=virtio \
    -append "root=/dev/vda rw rootfstype=ext4 console=ttyS0 quiet loglevel=3 panic=-1 init=/bin/bash -- /guest-init.sh" 2>&1 | tr -d '\r'
  rm /tmp/d.img
done
