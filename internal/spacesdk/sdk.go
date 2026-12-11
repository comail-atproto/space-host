// Package spacesdk verifies common paired reads and credentials in Go and delegates
// other Spaces operations to the pinned, unmodified SDK. Network policy stays in Go.
package spacesdk

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/comail-atproto/space-host/internal/messageread"
)

//go:embed bundle.mjs
var bundle string

var ErrVerification = errors.New("spacesdk: upstream SDK verification failed")

const (
	callTimeout = 2 * time.Minute
	maxHeader   = 128 << 10
	maxOutput   = 100 << 20
	maxChunk    = 64 << 10
)

var defaultPool = sync.OnceValue(newWorkerPool)

// WorkerCounts returns held verification slots and the pool limit. SDK calls
// and Go STAR checks share these slots.
func WorkerCounts() (busy, limit int) {
	p := defaultPool()
	return len(p.busy), cap(p.busy)
}

func newWorkerPool() *workerPool {
	node := os.Getenv("COMAIL_SPACES_NODE")
	if node == "" {
		node = "node"
	}
	size, err := strconv.Atoi(os.Getenv("COMAIL_SPACES_WORKERS"))
	if err != nil || size < 1 || size > 32 {
		// SDK fallback holds its worker while Go waits on the PDS.
		size = 8
	}
	return &workerPool{node: node, busy: make(chan struct{}, size), idleTimeout: 5 * time.Minute}
}

type workerPool struct {
	node           string
	idleTimeout    time.Duration
	busy           chan struct{}
	mu             sync.Mutex
	idle           []*sdkWorker
	waiters        []*waiter
	backgroundBusy int
	retiring       sync.WaitGroup
}

func (p *workerPool) acquire(ctx context.Context, paired bool) (worker *sdkWorker, err error) {
	observe := capacityAcquire(ctx)
	defer func() { observe.finish(worker) }()
	stopWait := func() {}
	if paired {
		stopWait = messageread.StartWorkerWait(ctx)
	}
	// Go STAR fallback already holds a slot, including its original-byte prefix.
	reservation, _ := ctx.Value(starReservationKey{}).(*starReservation)
	reserved := reservation != nil && reservation.pool == p && reservation.taken.CompareAndSwap(false, true)
	if !reserved {
		if err := p.reserve(ctx); err != nil {
			stopWait()
			return nil, err
		}
	} else if ctx.Err() != nil {
		stopWait()
		p.unreserve(workClass(ctx))
		return nil, ErrVerification
	}
	stopWait()
	observe.acquired()

	p.mu.Lock()
	if n := len(p.idle); n > 0 {
		worker = p.idle[n-1]
		p.idle[n-1] = nil
		p.idle = p.idle[:n-1]
		if worker.idleTimer != nil {
			worker.idleTimer.Stop()
			worker.idleTimer = nil
		}
	}
	p.mu.Unlock()
	if worker != nil {
		select {
		case <-worker.exited:
			worker.close()
		default:
			worker.class = workClass(ctx)
			return worker, nil
		}
	}
	worker, err = startWorker(p.node)
	if err != nil {
		p.unreserve(workClass(ctx))
		return nil, ErrVerification
	}
	worker.class = workClass(ctx)
	return worker, nil
}

func (p *workerPool) release(worker *sdkWorker, reuse bool) {
	capacityRelease(worker)
	class := worker.class
	if reuse {
		p.mu.Lock()
		p.idle = append(p.idle, worker)
		if p.idleTimeout > 0 {
			worker.idleGeneration++
			generation := worker.idleGeneration
			worker.idleTimer = time.AfterFunc(p.idleTimeout, func() { p.retireIdle(worker, generation) })
		}
		p.mu.Unlock()
	} else {
		worker.close()
	}
	p.unreserve(class)
}

func (p *workerPool) retireIdle(worker *sdkWorker, generation uint64) {
	p.mu.Lock()
	// A timer that already fired may be waiting for mu while the worker is
	// acquired and released again. It must not retire the new idle period.
	if worker.idleTimer == nil || worker.idleGeneration != generation {
		p.mu.Unlock()
		return
	}
	for i, idle := range p.idle {
		if idle == worker {
			// An admitted request may still need this idle process. Retry if
			// there is no free slot to count the process while it is reaped.
			if len(p.busy) == cap(p.busy) {
				worker.idleTimer.Stop()
				worker.idleTimer = time.AfterFunc(p.idleTimeout, func() { p.retireIdle(worker, generation) })
				p.mu.Unlock()
				return
			}
			p.busy <- struct{}{}
			p.retiring.Add(1)
			p.idle = slices.Delete(p.idle, i, i+1)
			worker.idleTimer = nil
			p.mu.Unlock()
			// Keep the slot until reaping finishes without blocking the pool.
			worker.close()
			p.unreserve(Interactive)
			p.retiring.Done()
			return
		}
	}
	p.mu.Unlock()
}

type sdkWorker struct {
	leased      bool
	leaseKey    []byte
	leaseCalls  uint64
	class       Class
	process     *os.Process
	input       *os.File
	output      *os.File
	reader      *bufio.Reader
	exited      chan struct{}
	initialized bool

	idleTimer      *time.Timer // guarded by workerPool.mu
	idleGeneration uint64      // guarded by workerPool.mu

	// reaping is set before the process is reaped. After that its group ID
	// may belong to another process, so kill() must not signal the group.
	mu      sync.Mutex
	reaping bool
	// done is the line that ends the current call. Its nonce goes only to the
	// worker's main thread, so an isolate cannot end a call early by writing
	// a done line.
	done      string
	codeCache string
}

func startWorker(node string) (*sdkWorker, error) {
	read, write, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer read.Close()
	stdout, stdoutWrite, err := os.Pipe()
	if err != nil {
		_ = write.Close()
		return nil, err
	}
	defer stdoutWrite.Close()
	// The broker service denies writable executable memory. The permission
	// model denies child processes, path-based file access, native addons,
	// WASI and the inspector; already-open descriptors keep working.
	cmd := exec.Command(node, "--permission", "--allow-worker", "--jitless", "--input-type=commonjs")
	// A separate process group lets close() stop anything the worker started.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdin = strings.NewReader(bundle)
	cmd.ExtraFiles = []*os.File{read}
	cmd.Stdout = stdoutWrite
	cmd.Stderr = io.Discard
	// Keep Node options and application credentials out of the worker.
	cmd.Env = workerEnv()
	if err := cmd.Start(); err != nil {
		_ = write.Close()
		_ = stdout.Close()
		return nil, err
	}
	worker := &sdkWorker{
		process: cmd.Process, input: write, output: stdout,
		reader: bufio.NewReaderSize(stdout, maxChunk), exited: make(chan struct{}),
	}
	go func() {
		// Stop anything the worker started, even if it exited by itself.
		waitExit(cmd.Process.Pid)
		worker.mu.Lock()
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		worker.reaping = true
		worker.mu.Unlock()
		_ = cmd.Wait()
		capacityWorkerReaped(worker, cmd.ProcessState)
		close(worker.exited)
	}()
	return worker, nil
}

func (w *sdkWorker) kill() {
	w.mu.Lock()
	if !w.reaping {
		_ = syscall.Kill(-w.process.Pid, syscall.SIGKILL)
	}
	w.mu.Unlock()
	_ = w.process.Kill()
}

func (w *sdkWorker) close() {
	w.kill()
	_ = w.input.Close()
	_ = w.output.Close()
	<-w.exited
}

func (w *sdkWorker) begin(header []byte) error {
	if !w.initialized {
		// Send the embedded source once so Node can create fresh isolates from it.
		var size [4]byte
		binary.BigEndian.PutUint32(size[:], uint32(len(bundle)))
		if _, err := w.input.Write(size[:]); err != nil {
			return err
		}
		if _, err := w.input.WriteString(bundle); err != nil {
			return err
		}
		line, err := readBoundedLine(w.reader, len("{\"phase\":\"ready\",\"codeCache\":\"accepted\"}\n"))
		status, ok := readyLines[string(line)]
		if err != nil || !ok {
			return ErrVerification
		}
		w.codeCache = status
		if status == "rejected" {
			codeCacheRejected.Do(func() {
				slog.Warn("spacesdk: Node rejected the SDK code cache; SDK calls compile the bundle in full")
			})
		}
		if status == "off" && os.Getenv("COMAIL_SPACES_ISOLATE_TUNING") != "off" {
			tuningOffReported.Do(func() {
				slog.Warn("spacesdk: SDK worker reported isolate tuning is off although the broker did not turn it off")
			})
		}
		w.initialized = true
	}
	marker := byte('>')
	if w.leased {
		marker = '+'
		// Establish the manager-only key before this fresh isolate receives
		// any call input. It cannot choose a key after processing hostile data.
		if w.leaseKey == nil {
			if _, err := w.input.WriteString("L"); err != nil {
				return err
			}
			line, err := readBoundedLine(w.reader, 128)
			var ready struct {
				Phase string `json:"phase"`
				Key   string `json:"key"`
			}
			if err != nil || decodeStrict(line, &ready) != nil || ready.Phase != "lease" {
				return ErrVerification
			}
			w.leaseKey, err = hex.DecodeString(ready.Key)
			if err != nil || len(w.leaseKey) != 32 {
				return ErrVerification
			}
			w.leaseCalls = 0
		}
	}
	return w.startFrame(marker, header)
}

func (w *sdkWorker) startFrame(marker byte, header []byte) error {
	var nonce string
	var frame []byte
	if marker == '>' {
		var random [16]byte
		_, _ = rand.Read(random[:])
		nonce = base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(random[:])
		frame = []byte(string(marker) + nonce)
	} else {
		if len(w.leaseKey) != 32 {
			return ErrVerification
		}
		w.leaseCalls++
		mac := hmac.New(sha256.New, w.leaseKey)
		_, _ = mac.Write([]byte(string(marker) + strconv.FormatUint(w.leaseCalls, 10)))
		nonce = hex.EncodeToString(mac.Sum(nil)[:16])
		frame = []byte{marker}
	}
	w.done = "{\"phase\":\"done\",\"nonce\":\"" + nonce + "\"}\n"
	_, err := w.input.Write(append(frame, header...))
	return err
}

type callHeader struct {
	Phase string `json:"phase"`
	Input any    `json:"input"`
}

// Call sends private inputs over fd 3 and reads a bounded result from stdout.
func Call(ctx context.Context, input any, body io.Reader, output any) (err error) {
	if ctx == nil {
		return ErrVerification
	}
	defer func() {
		if err != nil {
			endFailedLease(ctx)
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	header, err := marshalLine(callHeader{Phase: "call", Input: input}, maxHeader)
	if err != nil {
		return ErrVerification
	}
	if closer, ok := body.(io.Closer); ok {
		defer closer.Close()
	}
	ctx, worker, release, err := reserveCall(ctx, header, false)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, worker.kill)
	reuse := false
	defer func() { release(stop() && ctx.Err() == nil && reuse) }()

	if err := worker.begin(header); err != nil {
		return ErrVerification
	}
	capacitySDKCall(ctx, header)
	line, err := worker.readResult(ctx, body, maxOutput)
	var result struct {
		Phase  string          `json:"phase"`
		Result json.RawMessage `json:"result"`
	}
	if err != nil || decodeStrict(line, &result) != nil || result.Phase != "result" || len(result.Result) == 0 ||
		json.Unmarshal(result.Result, output) != nil || ctx.Err() != nil {
		return ErrVerification
	}
	reuse = true
	return nil
}

type PreparedRead struct {
	Phase           string            `json:"phase"`
	Headers         map[string]string `json:"headers"`
	AcceptSignature string            `json:"acceptSignature"`
}

type PairedResponse struct {
	Headers [][2]string
	Body    io.ReadCloser
	Verify  bool
}

type ReadExchange func(context.Context, PreparedRead) (PairedResponse, error)

// CallPaired reserves one worker from preparation through verification.
// The worker seals the action and target before the HTTP exchange starts.
func CallPaired(ctx context.Context, input any, exchange ReadExchange, output any) (verifiedResult bool, retained io.ReadCloser, err error) {
	if ctx == nil {
		return false, nil, ErrVerification
	}
	defer func() {
		if err != nil {
			endFailedLease(ctx)
		}
	}()
	if exchange == nil || output == nil {
		return false, nil, ErrVerification
	}
	callCtx, cancel := context.WithTimeout(ctx, callTimeout)
	transferredContext := false
	defer func() {
		if !transferredContext {
			cancel()
		}
	}()

	initial, err := marshalLine(callHeader{Phase: "prepare", Input: input}, maxHeader)
	if err != nil {
		return false, nil, ErrVerification
	}
	callCtx, worker, release, err := reserveCall(callCtx, initial, true)
	if err != nil {
		return false, nil, err
	}
	stop := context.AfterFunc(callCtx, worker.kill)
	reuse := false
	defer func() { release(stop() && callCtx.Err() == nil && reuse) }()

	if err := worker.begin(initial); err != nil {
		return false, nil, ErrVerification
	}
	capacitySDKCall(callCtx, initial)
	preparedLine, err := readBoundedLine(worker.reader, maxHeader)
	if err != nil {
		return false, nil, ErrVerification
	}
	var prepared PreparedRead
	if err := decodeStrict(preparedLine, &prepared); err != nil || prepared.Phase != "prepared" ||
		len(prepared.Headers) == 0 || prepared.AcceptSignature == "" || callCtx.Err() != nil {
		return false, nil, ErrVerification
	}
	response, exchangeErr := exchange(callCtx, prepared)
	if response.Body != nil {
		defer func() {
			if !transferredContext {
				_ = response.Body.Close()
			}
		}()
	}
	if callCtx.Err() != nil {
		return false, nil, ErrVerification
	}
	if exchangeErr != nil {
		return false, nil, exchangeErr
	}
	if !response.Verify {
		const abort = "{\"phase\":\"abort\"}\n"
		const aborted = "{\"phase\":\"aborted\"}\n"
		if _, err := worker.input.WriteString(abort); err != nil || worker.expect(aborted) != nil ||
			worker.finish() != nil || callCtx.Err() != nil {
			return false, nil, ErrVerification
		}
		reuse = !worker.leased
		if response.Body != nil {
			transferredContext = true
			return false, &cancelOnCloseBody{ReadCloser: response.Body, cancel: cancel}, nil
		}
		return false, nil, nil
	}
	if response.Body == nil {
		return false, nil, ErrVerification
	}
	responseLine, err := marshalLine(struct {
		Phase   string      `json:"phase"`
		Headers [][2]string `json:"headers"`
	}{Phase: "response", Headers: response.Headers}, maxHeader)
	if err != nil {
		return false, nil, ErrVerification
	}
	if _, err := worker.input.Write(responseLine); err != nil {
		return false, nil, ErrVerification
	}
	verifiedLine, err := worker.readResult(callCtx, response.Body, maxOutput-len(preparedLine))
	if err != nil {
		return false, nil, ErrVerification
	}
	var verified struct {
		Phase  string          `json:"phase"`
		Result json.RawMessage `json:"result"`
	}
	if err := decodeStrict(verifiedLine, &verified); err != nil || verified.Phase != "verified" || len(verified.Result) == 0 {
		return false, nil, ErrVerification
	}
	if err := json.Unmarshal(verified.Result, output); err != nil || callCtx.Err() != nil {
		return false, nil, ErrVerification
	}
	reuse = true
	return true, nil, nil
}

// After it receives the bundle, a worker process reports once whether its
// isolates load the SDK from the code cache.
var readyLines = map[string]string{
	"{\"phase\":\"ready\",\"codeCache\":\"accepted\"}\n": "accepted",
	"{\"phase\":\"ready\",\"codeCache\":\"rejected\"}\n": "rejected",
	"{\"phase\":\"ready\",\"codeCache\":\"off\"}\n":      "off",
}

var codeCacheRejected, tuningOffReported sync.Once

func (w *sdkWorker) readResult(ctx context.Context, body io.Reader, limit int) ([]byte, error) {
	written := make(chan error, 1)
	go func() {
		err := w.writeBody(ctx, body)
		if err != nil {
			w.kill()
		}
		written <- err
	}()
	line, err := readBoundedLine(w.reader, limit-len(w.done))
	if err != nil || w.finish() != nil {
		return nil, ErrVerification
	}
	select {
	case err := <-written:
		if err == nil {
			return line, nil
		}
	case <-ctx.Done():
	}
	return nil, ErrVerification
}

func (w *sdkWorker) writeBody(ctx context.Context, body io.Reader) error {
	var size [4]byte
	if body != nil {
		buffer := make([]byte, maxChunk)
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			n, err := body.Read(buffer)
			if n > 0 {
				binary.BigEndian.PutUint32(size[:], uint32(n))
				if _, err := w.input.Write(size[:]); err != nil {
					return err
				}
				if _, err := w.input.Write(buffer[:n]); err != nil {
					return err
				}
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
		}
		clear(size[:])
	}
	_, err := w.input.Write(size[:])
	return err
}

func (w *sdkWorker) expect(value string) error {
	line, err := readBoundedLine(w.reader, len(value))
	if err != nil || string(line) != value {
		return ErrVerification
	}
	return nil
}

func (w *sdkWorker) finish() error {
	if err := w.expect(w.done); err != nil || w.reader.Buffered() != 0 {
		return ErrVerification
	}
	return nil
}

type cancelOnCloseBody struct {
	io.ReadCloser
	cancel context.CancelFunc
	once   sync.Once
}

func (b *cancelOnCloseBody) Read(data []byte) (int, error) {
	n, err := b.ReadCloser.Read(data)
	if err != nil {
		_ = b.Close()
	}
	return n, err
}

func (b *cancelOnCloseBody) Close() error {
	var err error
	b.once.Do(func() {
		err = b.ReadCloser.Close()
		b.cancel()
	})
	return err
}

func marshalLine(value any, limit int) ([]byte, error) {
	data, err := json.Marshal(value)
	if err != nil || len(data)+1 > limit {
		return nil, ErrVerification
	}
	return append(data, '\n'), nil
}

func readBoundedLine(reader *bufio.Reader, limit int) ([]byte, error) {
	var line []byte
	for {
		part, err := reader.ReadSlice('\n')
		if len(line)+len(part) > limit {
			return nil, ErrVerification
		}
		line = append(line, part...)
		if err == nil {
			return line, nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
	}
}

func decodeStrict(data []byte, output any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(output); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return ErrVerification
	}
	return nil
}

// Commit and Record carry verified output, not wire response claims.
type Commit struct {
	Version  int64  `json:"ver"`
	Repo     string `json:"repo"`
	Space    string `json:"space"`
	Revision string `json:"rev"`
	Data     []byte `json:"data"`
}
type Record struct {
	Collection string `json:"collection"`
	RKey       string `json:"rkey"`
	CID        string `json:"cid"`
	Value      []byte `json:"value"`
}
type Repository struct {
	Commit    Commit   `json:"commit"`
	CommitCID string   `json:"commitCID"`
	IndexCID  string   `json:"indexCID"`
	Records   []Record `json:"records"`
}

type RepoOp struct {
	Revision   string  `json:"rev"`
	Collection string  `json:"collection"`
	RKey       string  `json:"rkey"`
	CID        *string `json:"cid"`
	Prev       *string `json:"prev"`
	Value      []byte  `json:"value"`
}

type RepoOpsPage struct {
	Commit    Commit   `json:"commit"`
	CommitCID string   `json:"commitCID"`
	Cursor    *string  `json:"cursor"`
	Ops       []RepoOp `json:"ops"`
}

// RepoOpsBody carries a MAC-verified commit and the operations supplied with it.
// Consumers must check the operations against that commit.
type RepoOpsBody struct {
	Page      RepoOpsPage
	WireBytes int
}

func (*RepoOpsBody) Read([]byte) (int, error) { return 0, io.EOF }
func (*RepoOpsBody) Close() error             { return nil }

type VerifiedRecord struct {
	URI   string `json:"uri"`
	CID   string `json:"cid"`
	Value []byte `json:"value"`
}

// RecordBody retains the Lex JSON body for callers that read it directly.
type RecordBody struct {
	io.ReadCloser
	Record    VerifiedRecord
	WireBytes int
}

// RepositoryBody carries fully verified SDK output within this process. A
// network response cannot create this body type by supplying a header.
type RepositoryBody struct{ repository Repository }

func (b *RepositoryBody) Read([]byte) (int, error) { return 0, io.EOF }
func (b *RepositoryBody) Close() error             { return nil }
func (b *RepositoryBody) Repository() Repository   { return b.repository }
func NewRepositoryBody(repository Repository) *RepositoryBody {
	return &RepositoryBody{repository: repository}
}

// CommitBody preserves a verified commit across the trusted transport boundary.
type CommitBody struct {
	io.ReadCloser
	commit Commit
}

func (b *CommitBody) Commit() Commit { return b.commit }
func NewCommitBody(body io.ReadCloser, commit Commit) *CommitBody {
	return &CommitBody{ReadCloser: body, commit: commit}
}

// workerEnv keeps Node options and application credentials out of the worker.
// COMAIL_SPACES_ISOLATE_TUNING=off, exactly, turns off the faster SDK load
// (code cache and small curve tables); every call still gets a fresh isolate.
func workerEnv() []string {
	env := []string{"PATH=" + os.Getenv("PATH")}
	if os.Getenv("COMAIL_SPACES_ISOLATE_TUNING") == "off" {
		env = append(env, "COMAIL_SPACES_ISOLATE_TUNING=off")
	}
	return env
}
