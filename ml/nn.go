package ml

import (
	"math"
	"math/rand"
	"time"
)

// Activation identifies a layer activation function.
type Activation string

const (
	ActReLU    Activation = "relu"
	ActTanh    Activation = "tanh"
	ActLinear  Activation = "linear"
	ActSoftmax Activation = "softmax"
)

// DenseLayer stores learned weights and biases for one fully connected neural layer.
type DenseLayer struct {
	In  int         `json:"in"`
	Out int         `json:"out"`
	Act Activation  `json:"act"`
	W   [][]float64 `json:"w"` // [out][in]
	B   []float64   `json:"b"` // [out]
}

// MLP is a serializable multi-layer neural network trained with Adam backpropagation.
type MLP struct {
	Layers []DenseLayer `json:"layers"`
}

// StandardScaler applies z-score normalization learned from training data.
type StandardScaler struct {
	Mean []float64 `json:"mean"`
	Std  []float64 `json:"std"`
}

// Fit computes per-feature mean and standard deviation.
func (s *StandardScaler) Fit(xs [][]float64) {
	if len(xs) == 0 {
		return
	}
	d := len(xs[0])
	s.Mean = make([]float64, d)
	s.Std = make([]float64, d)
	for _, x := range xs {
		for j := 0; j < d; j++ {
			s.Mean[j] += x[j]
		}
	}
	n := float64(len(xs))
	for j := 0; j < d; j++ {
		s.Mean[j] /= n
	}
	for _, x := range xs {
		for j := 0; j < d; j++ {
			diff := x[j] - s.Mean[j]
			s.Std[j] += diff * diff
		}
	}
	for j := 0; j < d; j++ {
		sd := math.Sqrt(s.Std[j] / n)
		if sd < 1e-6 {
			sd = 1.0
		}
		s.Std[j] = sd
	}
}

// Transform normalizes one vector using fitted mean/std.
func (s *StandardScaler) Transform(x []float64) []float64 {
	out := make([]float64, len(x))
	for j := range x {
		m, sd := 0.0, 1.0
		if j < len(s.Mean) {
			m = s.Mean[j]
		}
		if j < len(s.Std) && s.Std[j] > 1e-9 {
			sd = s.Std[j]
		}
		v := (x[j] - m) / sd
		if v > 8 {
			v = 8
		} else if v < -8 {
			v = -8
		}
		out[j] = v
	}
	return out
}

// NewMLP creates a network with He/Xavier initialization.
func NewMLP(sizes []int, acts []Activation, seed int64) *MLP {
	rng := rand.New(rand.NewSource(seed))
	layers := make([]DenseLayer, 0, len(acts))
	for i, act := range acts {
		in, out := sizes[i], sizes[i+1]
		scale := math.Sqrt(2.0 / float64(in+out))
		if act == ActReLU {
			scale = math.Sqrt(2.0 / float64(in))
		}
		w := make([][]float64, out)
		for o := 0; o < out; o++ {
			row := make([]float64, in)
			for j := 0; j < in; j++ {
				row[j] = rng.NormFloat64() * scale
			}
			w[o] = row
		}
		layers = append(layers, DenseLayer{
			In: in, Out: out, Act: act, W: w, B: make([]float64, out),
		})
	}
	return &MLP{Layers: layers}
}

// ParamCount returns total learnable weights + biases.
func (m *MLP) ParamCount() int {
	total := 0
	for _, l := range m.Layers {
		total += l.In*l.Out + l.Out
	}
	return total
}

func softmax(z []float64) []float64 {
	maxV := z[0]
	for _, v := range z[1:] {
		if v > maxV {
			maxV = v
		}
	}
	out := make([]float64, len(z))
	sum := 0.0
	for i, v := range z {
		e := math.Exp(v - maxV)
		out[i] = e
		sum += e
	}
	for i := range out {
		out[i] /= sum
	}
	return out
}

func (m *MLP) forwardCache(x []float64) (inputs [][]float64, pre [][]float64, acts [][]float64) {
	inputs = make([][]float64, len(m.Layers))
	pre = make([][]float64, len(m.Layers))
	acts = make([][]float64, len(m.Layers))
	cur := x
	for li, l := range m.Layers {
		inputs[li] = cur
		z := make([]float64, l.Out)
		for o := 0; o < l.Out; o++ {
			s := l.B[o]
			row := l.W[o]
			for j := 0; j < l.In; j++ {
				s += row[j] * cur[j]
			}
			z[o] = s
		}
		pre[li] = z
		a := make([]float64, l.Out)
		switch l.Act {
		case ActReLU:
			for o, v := range z {
				if v > 0 {
					a[o] = v
				}
			}
		case ActTanh:
			for o, v := range z {
				a[o] = math.Tanh(v)
			}
		case ActSoftmax:
			a = softmax(z)
		default:
			copy(a, z)
		}
		acts[li] = a
		cur = a
	}
	return inputs, pre, acts
}

// Forward runs inference on a single normalized feature vector.
func (m *MLP) Forward(x []float64) []float64 {
	_, _, acts := m.forwardCache(x)
	return acts[len(acts)-1]
}

// TrainOpts configures mini-batch Adam optimization.
type TrainOpts struct {
	Epochs      int
	LR          float64
	WeightDecay float64
	BatchSize   int
	Seed        int64
}

type adamState struct {
	mW, vW [][][]float64
	mB, vB [][]float64
	t      float64
}

func newAdam(m *MLP) *adamState {
	st := &adamState{
		mW: make([][][]float64, len(m.Layers)),
		vW: make([][][]float64, len(m.Layers)),
		mB: make([][]float64, len(m.Layers)),
		vB: make([][]float64, len(m.Layers)),
	}
	for li, l := range m.Layers {
		st.mW[li] = make([][]float64, l.Out)
		st.vW[li] = make([][]float64, l.Out)
		for o := 0; o < l.Out; o++ {
			st.mW[li][o] = make([]float64, l.In)
			st.vW[li][o] = make([]float64, l.In)
		}
		st.mB[li] = make([]float64, l.Out)
		st.vB[li] = make([]float64, l.Out)
	}
	return st
}

func (m *MLP) applyAdam(st *adamState, gW [][][]float64, gB [][]float64, lr, wd float64, scale float64) {
	st.t++
	const b1, b2, eps = 0.9, 0.999, 1e-8
	bc1 := 1.0 - math.Pow(b1, st.t)
	bc2 := 1.0 - math.Pow(b2, st.t)
	for li := range m.Layers {
		l := &m.Layers[li]
		for o := 0; o < l.Out; o++ {
			gb := gB[li][o] * scale
			st.mB[li][o] = b1*st.mB[li][o] + (1-b1)*gb
			st.vB[li][o] = b2*st.vB[li][o] + (1-b2)*gb*gb
			mHat := st.mB[li][o] / bc1
			vHat := st.vB[li][o] / bc2
			l.B[o] -= lr * mHat / (math.Sqrt(vHat) + eps)

			for j := 0; j < l.In; j++ {
				gw := gW[li][o][j]*scale + wd*l.W[o][j]
				st.mW[li][o][j] = b1*st.mW[li][o][j] + (1-b1)*gw
				st.vW[li][o][j] = b2*st.vW[li][o][j] + (1-b2)*gw*gw
				mwH := st.mW[li][o][j] / bc1
				vwH := st.vW[li][o][j] / bc2
				l.W[o][j] -= lr * mwH / (math.Sqrt(vwH) + eps)
			}
		}
	}
}

func (m *MLP) zeroGrads() ([][][]float64, [][]float64) {
	gW := make([][][]float64, len(m.Layers))
	gB := make([][]float64, len(m.Layers))
	for li, l := range m.Layers {
		gW[li] = make([][]float64, l.Out)
		for o := 0; o < l.Out; o++ {
			gW[li][o] = make([]float64, l.In)
		}
		gB[li] = make([]float64, l.Out)
	}
	return gW, gB
}

func (m *MLP) backwardAdd(inputs, pre, acts [][]float64, dOut []float64, gW [][][]float64, gB [][]float64) {
	delta := dOut
	for li := len(m.Layers) - 1; li >= 0; li-- {
		l := m.Layers[li]
		dPrev := make([]float64, l.In)
		for o := 0; o < l.Out; o++ {
			d := delta[o]
			gB[li][o] += d
			in := inputs[li]
			for j := 0; j < l.In; j++ {
				gW[li][o][j] += d * in[j]
				dPrev[j] += l.W[o][j] * d
			}
		}
		if li > 0 {
			prevAct := m.Layers[li-1].Act
			prevOut := acts[li-1]
			prevZ := pre[li-1]
			for j := range dPrev {
				switch prevAct {
				case ActReLU:
					if prevZ[j] <= 0 {
						dPrev[j] = 0
					}
				case ActTanh:
					dPrev[j] *= 1.0 - prevOut[j]*prevOut[j]
				}
			}
		}
		delta = dPrev
	}
}

// TrainClassifier trains a softmax classifier using cross-entropy loss and Adam.
func (m *MLP) TrainClassifier(xs [][]float64, ys []int, opts TrainOpts) ([]float64, int64) {
	start := time.Now()
	if opts.BatchSize <= 0 {
		opts.BatchSize = 16
	}
	rng := rand.New(rand.NewSource(opts.Seed))
	st := newAdam(m)
	idx := make([]int, len(xs))
	for i := range idx {
		idx[i] = i
	}
	curve := make([]float64, 0, opts.Epochs)
	for ep := 0; ep < opts.Epochs; ep++ {
		rng.Shuffle(len(idx), func(i, j int) { idx[i], idx[j] = idx[j], idx[i] })
		lossSum := 0.0
		for b := 0; b < len(idx); b += opts.BatchSize {
			end := b + opts.BatchSize
			if end > len(idx) {
				end = len(idx)
			}
			gW, gB := m.zeroGrads()
			for _, k := range idx[b:end] {
				inputs, pre, acts := m.forwardCache(xs[k])
				probs := acts[len(acts)-1]
				y := ys[k]
				p := probs[y]
				if p < 1e-12 {
					p = 1e-12
				}
				lossSum -= math.Log(p)
				dOut := make([]float64, len(probs))
				copy(dOut, probs)
				dOut[y] -= 1.0
				m.backwardAdd(inputs, pre, acts, dOut, gW, gB)
			}
			m.applyAdam(st, gW, gB, opts.LR, opts.WeightDecay, 1.0/float64(end-b))
		}
		curve = append(curve, lossSum/float64(len(xs)))
	}
	return curve, time.Since(start).Milliseconds()
}

// TrainAutoencoder trains a regression/bottleneck autoencoder using MSE reconstruction loss and Adam.
func (m *MLP) TrainAutoencoder(xs [][]float64, opts TrainOpts) ([]float64, int64) {
	start := time.Now()
	if opts.BatchSize <= 0 {
		opts.BatchSize = 16
	}
	rng := rand.New(rand.NewSource(opts.Seed))
	st := newAdam(m)
	idx := make([]int, len(xs))
	for i := range idx {
		idx[i] = i
	}
	curve := make([]float64, 0, opts.Epochs)
	for ep := 0; ep < opts.Epochs; ep++ {
		rng.Shuffle(len(idx), func(i, j int) { idx[i], idx[j] = idx[j], idx[i] })
		lossSum := 0.0
		for b := 0; b < len(idx); b += opts.BatchSize {
			end := b + opts.BatchSize
			if end > len(idx) {
				end = len(idx)
			}
			gW, gB := m.zeroGrads()
			for _, k := range idx[b:end] {
				x := xs[k]
				inputs, pre, acts := m.forwardCache(x)
				out := acts[len(acts)-1]
				dOut := make([]float64, len(out))
				invD := 2.0 / float64(len(out))
				mse := 0.0
				for j := range out {
					diff := out[j] - x[j]
					mse += diff * diff
					dOut[j] = diff * invD
				}
				lossSum += mse / float64(len(out))
				m.backwardAdd(inputs, pre, acts, dOut, gW, gB)
			}
			m.applyAdam(st, gW, gB, opts.LR, opts.WeightDecay, 1.0/float64(end-b))
		}
		curve = append(curve, lossSum/float64(len(xs)))
	}
	return curve, time.Since(start).Milliseconds()
}

// ReconMSE returns mean squared reconstruction error between input and output.
func ReconMSE(in, out []float64) float64 {
	sum := 0.0
	for i := range in {
		d := out[i] - in[i]
		sum += d * d
	}
	return sum / float64(len(in))
}
