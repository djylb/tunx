package tunx_test

import (
	"crypto/rand"
	"fmt"

	"github.com/djylb/tunx"
)

func ExampleRandomMAC() {
	mac, err := tunx.RandomMAC(rand.Reader)
	if err != nil {
		panic(err)
	}
	fmt.Println("unicast", mac[0]&1 == 0)
	fmt.Println("locally administered", mac[0]&2 != 0)
	// Output:
	// unicast true
	// locally administered true
}
